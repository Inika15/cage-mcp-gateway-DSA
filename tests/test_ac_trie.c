#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * Phase 6b: Aho-Corasick scale benchmark.
 *   - 10,000 generated rules loaded into one automaton
 *   - correctness against a naive matcher on random snippets
 *   - a 1 MB payload scanned for the worst case (nothing matches) and for a
 *     match planted in the last bytes
 *   - build time and resident memory of the automaton
 *
 * BENCH_SLOWDOWN (default 1) loosens the time limits for sanitizer builds.
 */

#include "aho_corasick.h"
#include "common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef BENCH_SLOWDOWN
#define BENCH_SLOWDOWN 1
#endif
#ifndef N_RULES
#define N_RULES 10000
#endif
#define PAYLOAD_BYTES (1024u * 1024u)

static int checks = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void)                    /* xorshift64*, deterministic */
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return (uint32_t)((rng_state * 0x2545F4914F6CDD1Dull) >> 32);
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}

/* rules use lower-case letters, digits and a few separators only */
static const char RULE_ALPHA[] = "abcdefghijklmnopqrstuvwxyz0123456789 /._-";
#define RULE_ALPHA_N (sizeof(RULE_ALPHA) - 1)

static char *rules[N_RULES];
static int   rule_sev[N_RULES];

static void gen_rules(void)
{
    int i;
    for (i = 0; i < N_RULES; i++) {
        size_t len = 6 + rnd() % 19, k;           /* 6..24 bytes */
        char *s = malloc(len + 1);
        CHECK(s);
        for (k = 0; k < len; k++)
            s[k] = RULE_ALPHA[rnd() % RULE_ALPHA_N];
        s[len] = '\0';
        rules[i] = s;
        rule_sev[i] = 1 + (int)(rnd() % 3);
    }
}

/* naive reference: highest severity among rules contained in text, 0 if none */
static int naive_max_sev(const char *text, size_t len)
{
    int best = 0, i;
    for (i = 0; i < N_RULES; i++) {
        size_t rl = strlen(rules[i]);
        size_t p;
        if (rule_sev[i] <= best || rl > len) continue;
        for (p = 0; p + rl <= len; p++) {
            if (memcmp(text + p, rules[i], rl) == 0) { best = rule_sev[i]; break; }
        }
    }
    return best;
}

int main(void)
{
    AhoCorasickAutomaton *ac;
    char *payload, snippet[160], matched[AC_MATCHED_PATTERN_MAX];
    double t0, t1, best_ms, build_ms;
    int i, sev, iter;
    size_t k;

    printf("THE_CAGE Aho-Corasick benchmark: %d rules, %u byte payload\n", N_RULES, PAYLOAD_BYTES);
    gen_rules();

    ac = ac_init();
    CHECK(ac);
    t0 = now_ms();
    for (i = 0; i < N_RULES; i++)
        CHECK(ac_insert_pattern(ac, rules[i], rule_sev[i]));
    ac_build_failure_links(ac);
    t1 = now_ms();
    build_ms = t1 - t0;
    {
        double mb = (double)ac_memory_bytes(ac) / (1024.0 * 1024.0);
        printf("  build:    %.0f ms, %d nodes (%.1f MB of automaton), %d patterns\n",
               build_ms, ac->total_nodes, mb, ac->pattern_count);
    }
    CHECK(ac->pattern_count > N_RULES - 50);       /* a few random duplicates at most */

    /* ---- correctness against the naive matcher ------------------------------- */
    for (iter = 0; iter < 300; iter++) {
        size_t len = 20 + rnd() % 120, pos = 0;
        int want, got;
        int embeds = (int)(rnd() % 3);
        for (k = 0; k < len; k++)
            snippet[k] = RULE_ALPHA[rnd() % RULE_ALPHA_N];
        while (embeds-- > 0) {
            const char *r = rules[rnd() % N_RULES];
            size_t rl = strlen(r);
            if (rl <= len) { pos = rnd() % (len - rl + 1); memcpy(snippet + pos, r, rl); }
        }
        snippet[len] = '\0';
        want = naive_max_sev(snippet, len);
        got = 0;
        if (ac_search_n(ac, snippet, len, matched, sizeof(matched), &sev))
            got = sev;
        CHECK(got == want);
    }
    printf("  correct:  300 random snippets agree with a naive matcher\n");

    /* ---- 1 MB payload -------------------------------------------------------- */
    payload = malloc(PAYLOAD_BYTES + 64);
    CHECK(payload);
    for (k = 0; k < PAYLOAD_BYTES; k++)            /* upper-case and punctuation: no rule can occur */
        payload[k] = (char)("ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*(){}[]"[rnd() % 39]);
    payload[PAYLOAD_BYTES] = '\0';

    best_ms = 1e9;
    for (iter = 0; iter < 7; iter++) {
        t0 = now_ms();
        CHECK(!ac_search_n(ac, payload, PAYLOAD_BYTES, matched, sizeof(matched), &sev));
        t1 = now_ms();
        if (t1 - t0 < best_ms) best_ms = t1 - t0;
    }
    printf("  no match: %.2f ms per MB  (%.0f MB/s)\n", best_ms, 1000.0 / best_ms);
    CHECK(best_ms < 100.0 * BENCH_SLOWDOWN);

    {   /* a rule planted in the final bytes must be found */
        const char *r = rules[N_RULES / 2];
        size_t rl = strlen(r);
        memcpy(payload + PAYLOAD_BYTES - rl, r, rl);
        best_ms = 1e9;
        for (iter = 0; iter < 7; iter++) {
            t0 = now_ms();
            CHECK(ac_search_n(ac, payload, PAYLOAD_BYTES, matched, sizeof(matched), &sev));
            t1 = now_ms();
            if (t1 - t0 < best_ms) best_ms = t1 - t0;
        }
        CHECK(sev >= 1 && sev <= 3);
        printf("  planted:  %.2f ms per MB  (found, severity %d)\n", best_ms, sev);
        CHECK(best_ms < 100.0 * BENCH_SLOWDOWN);
    }

    /* ---- typical inspector input: one 4 KB command ---------------------------- */
    best_ms = 1e9;
    for (iter = 0; iter < 200; iter++) {
        t0 = now_ms();
        (void)ac_search_n(ac, payload, 4095, matched, sizeof(matched), &sev);
        t1 = now_ms();
        if (t1 - t0 < best_ms) best_ms = t1 - t0;
    }
    printf("  4 KB cmd: %.4f ms against %d rules\n", best_ms, N_RULES);
    CHECK(best_ms < 0.4 * BENCH_SLOWDOWN);

    free(payload);
    for (i = 0; i < N_RULES; i++) free(rules[i]);
    ac_destroy(ac);
    printf("All %d checks passed.\n", checks);
    return 0;
}
