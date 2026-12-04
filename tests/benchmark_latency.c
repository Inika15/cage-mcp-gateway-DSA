#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * Phase 6c: inspection latency benchmark.
 *
 * Times the Inspector's whole per-message path with the SHIPPED rule set:
 *   JSON-RPC parse -> argument extraction -> canonicalize -> Aho-Corasick ->
 *   entropy scan -> verdict
 * over a mix of benign, obfuscated-malicious and near-maximum-size commands,
 * and requires the 99th percentile to stay under 0.8 ms (the spec's turnaround
 * budget). BENCH_SLOWDOWN (default 1) loosens the limit for sanitizer builds.
 *
 * Run from the project root (it loads ./rules).
 */

#include "aho_corasick.h"
#include "common.h"
#include "mcp_parser.h"
#include "rules.h"
#include "server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef BENCH_SLOWDOWN
#define BENCH_SLOWDOWN 1
#endif
#ifndef BENCH_ROUNDS
#define BENCH_ROUNDS 20000
#endif
#define LIMIT_P99_US (800.0 * BENCH_SLOWDOWN)

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* One tools/call message for `cmd` (JSON-escaped here). */
static size_t make_msg(char *out, size_t cap, int id, const char *tool, const char *cmd)
{
    size_t n = 0;
    const char *p;
    n += (size_t)snprintf(out + n, cap - n,
                          "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"tools/call\",\"params\":{\"name\":\"%s\","
                          "\"arguments\":{\"%s\":\"", id, tool, strcmp(tool, "sql_query") == 0 ? "query" : "command");
    for (p = cmd; *p && n + 8 < cap; p++) {
        if (*p == '"' || *p == '\\') out[n++] = '\\';
        out[n++] = *p;
    }
    n += (size_t)snprintf(out + n, cap - n, "\"}}}");
    return n;
}

typedef struct {
    const char *label;
    const char *tool;
    const char *cmd;
} Sample;

static const Sample SAMPLES[] = {
    { "short benign",       "execute_command", "ls -la /home/user/project" },
    { "build command",      "execute_command", "cd /workspace && make -j8 && ./run_tests --filter parser --verbose" },
    { "pipeline",           "bash",            "grep -rn 'TODO' src/ | sort | uniq -c | sort -rn | head -n 20" },
    { "sql benign",         "sql_query",       "SELECT id, name, email FROM users WHERE created_at > '2024-01-01' ORDER BY id LIMIT 100" },
    { "obfuscated attack",  "execute_command", "sudo bash -c \"r''m${IFS}-rf${IFS}/\"" },
    { "ansi-c attack",      "execute_command", "$'\\x72\\x6d' -rf /" },
    { "path attack",        "execute_command", "cat /tmp/../etc//shadow" },
    { "gtfobins attack",    "execute_command", "awk 'BEGIN {system(\"/bin/sh\")}'" },
    { "encoded payload",    "execute_command", "echo TyskTmpQLemNrRgz2AiYfauTmn7s2iXRkQZ1wdWO9Qvu" },
    { "sql attack",         "sql_query",       "SELECT * FROM users; DROP TABLE users; --" },
};
#define N_SAMPLES (sizeof(SAMPLES) / sizeof(SAMPLES[0]))

int main(void)
{
    AhoCorasickAutomaton *ac = ac_init();
    RulesStats rs = { 0, 0, 0 };
    static char msg[MCP_MAX_MESSAGE];
    static char cmd[MAX_PAYLOAD_LEN];
    static char big[MAX_PAYLOAD_LEN];
    static CageVerdict v;
    uint64_t *lat = malloc(sizeof(*lat) * BENCH_ROUNDS * (N_SAMPLES + 1));
    size_t nlat = 0, i, r, k;
    uint64_t total = 0;
    int bad = 0;

    if (!ac || !lat || !rules_load_dir(ac, "rules", &rs)) {
        fprintf(stderr, "cannot load rules/ (run from the project root)\n");
        return 2;
    }
    ac_build_failure_links(ac);
    printf("THE_CAGE latency benchmark: %d patterns, %d rounds per sample, p99 limit %.0f us\n",
           ac->pattern_count, BENCH_ROUNDS, LIMIT_P99_US);

    /* a near-maximum command: ~4000 bytes of ordinary build-script text */
    {
        static const char chunk[] = "echo step-000 && ls -la /tmp/work && ";   /* 37 bytes */
        for (k = 0; k + sizeof(chunk) < 3900; k += sizeof(chunk) - 1)
            memcpy(big + k, chunk, sizeof(chunk) - 1);
        big[k] = '\0';
    }

    printf("  %-20s %8s %8s %8s %8s   %s\n", "sample", "p50 us", "p99 us", "max us", "bytes", "verdict");

    for (i = 0; i <= N_SAMPLES; i++) {
        const char *label = i < N_SAMPLES ? SAMPLES[i].label : "near-max 4 KB";
        const char *tool  = i < N_SAMPLES ? SAMPLES[i].tool : "execute_command";
        const char *text  = i < N_SAMPLES ? SAMPLES[i].cmd : big;
        size_t mlen = make_msg(msg, sizeof(msg), 1, tool, text);
        uint64_t *s = &lat[nlat];
        const char *verdict = "";

        for (r = 0; r < BENCH_ROUNDS; r++) {
            McpMessage m;
            size_t clen = 0;
            bool sql, deny = true;
            uint64_t t0 = now_ns(), t1;

            if (mcp_parse(msg, mlen, &m) == MCP_OK && mcp_should_inspect(&m) &&
                mcp_command_text(&m, cmd, sizeof(cmd), &clen)) {
                sql = strcmp(tool, "sql_query") == 0;
                cage_inspect_text(ac, cmd, clen, sql, false, &v);
                deny = v.deny;
            }
            t1 = now_ns();
            s[r] = t1 - t0;
            total += s[r];
            verdict = deny ? "deny" : "allow";
        }
        qsort(s, BENCH_ROUNDS, sizeof(*s), cmp_u64);
        printf("  %-20s %8.1f %8.1f %8.1f %8zu   %s\n", label, (double)s[BENCH_ROUNDS / 2] / 1e3,
               (double)s[BENCH_ROUNDS * 99 / 100] / 1e3, (double)s[BENCH_ROUNDS - 1] / 1e3, mlen, verdict);
        if (i < N_SAMPLES && strncmp(label, "obfuscated", 10) != 0 && strstr(label, "attack") &&
            strcmp(verdict, "deny") != 0)
            bad++;
        if (strstr(label, "benign") && strcmp(verdict, "allow") != 0)
            bad++;
        nlat += BENCH_ROUNDS;
    }

    qsort(lat, nlat, sizeof(*lat), cmp_u64);
    {
        double mean = (double)total / (double)nlat / 1e3;
        double p50 = (double)lat[nlat / 2] / 1e3, p99 = (double)lat[nlat * 99 / 100] / 1e3;
        double p999 = (double)lat[nlat * 999 / 1000] / 1e3, mx = (double)lat[nlat - 1] / 1e3;
        printf("  ALL (%zu inspections): mean %.1f us, p50 %.1f, p99 %.1f, p99.9 %.1f, max %.1f us\n",
               nlat, mean, p50, p99, p999, mx);
        free(lat);
        ac_destroy(ac);
        if (bad) {
            printf("FAILED: %d sample(s) got the wrong verdict\n", bad);
            return 1;
        }
        if (p99 >= LIMIT_P99_US) {
            printf("FAILED: p99 %.1f us exceeds the %.0f us budget\n", p99, LIMIT_P99_US);
            return 1;
        }
        printf("PASS: p99 %.1f us is %.0fx under the 800 us budget\n", p99, 800.0 / p99);
    }
    return 0;
}
