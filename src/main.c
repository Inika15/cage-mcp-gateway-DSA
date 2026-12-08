#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "canonicalizer.h"
#include "common.h"
#include "rules.h"
#include "server.h"
#include "caps.h"
#include "telemetry.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CAGE_VERSION  "0.7.0"
#define DOWN_LINE_MAX (1u << 20)   /* longest line accepted from the downstream tool */

static struct {
    bool       quiet;
    int        hold_ms;
    CageServer *srv;
    uint64_t   client_token;       /* the stdio client, for downstream -> client traffic */
    pid_t      child;
    int        down_in, down_out;  /* parent's ends of the child's stdin / stdout        */
    pthread_mutex_t down_lock;
    bool       down_failed;
    Telemetry *tel;                /* dashboard backend, or NULL */
} G = { false, QUARANTINE_HOLD_MS, NULL, 0, -1, -1, -1, PTHREAD_MUTEX_INITIALIZER, false, NULL };

/* ------------------------------------------------------------- utilities */

static void sanitize(const char *s, char *d, size_t cap, size_t max_chars)
{
    size_t i = 0, o = 0;
    for (; s[i] && o < max_chars && o + 5 < cap; i++) {      /* never let input forge log lines */
        unsigned char c = (unsigned char)s[i];
        d[o++] = (c >= 32 && c < 127 && c != '"' && c != '\\') ? (char)c : '?';
    }
    if (s[i]) { d[o++] = '.'; d[o++] = '.'; d[o++] = '.'; }
    d[o] = '\0';
}

static const char *status_str(PayloadStatus s)
{
    switch (s) {
    case STATUS_PENDING:            return "pending";
    case STATUS_INSPECTING:         return "inspecting";
    case STATUS_VERIFIED_WAITING:   return "verified";
    case STATUS_RELEASED:           return "released";
    case STATUS_DROPPED_MALICIOUS:  return "dropped";
    case STATUS_DROPPED_RATE_LIMIT: return "rate-limited";
    }
    return "?";
}

static void nap_ms(long ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

static bool write_all_fd(int fd, const char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += w;
        n -= (size_t)w;
    }
    return true;
}

/* ----------------------------------------------------------------- hooks */

static void h_verified(const QueueItem *it, void *ctx)
{
    char cmd[128];
    (void)ctx;
    telemetry_emit(G.tel, TEL_HOLD, it, 0.0);
    if (G.quiet) return;
    sanitize(it->canonical_payload, cmd, sizeof(cmd), 80);
    LOG_INFO("HOLD    id=%llu client=%s hold=%dms cmd=\"%s\"",
             (unsigned long long)it->id, it->client_id, G.hold_ms, cmd);
}

static void forward_downstream(const QueueItem *it)
{
    size_t len = strlen(it->raw_payload);
    bool ok;
    if (G.down_in < 0)
        return;                                   /* audit mode: nothing to forward to */
    pthread_mutex_lock(&G.down_lock);
    ok = write_all_fd(G.down_in, it->raw_payload, len) && write_all_fd(G.down_in, "\n", 1);
    if (!ok && !G.down_failed) {
        G.down_failed = true;
        LOG_ERROR("%s", "downstream is not accepting input (exited?); further releases are discarded");
    }
    pthread_mutex_unlock(&G.down_lock);
}

static void h_release(const QueueItem *it, const struct timespec *at, void *ctx)
{
    (void)ctx;
    telemetry_emit(G.tel, TEL_RELEASE, it, (double)cage_timespec_diff_ns(at, &it->enqueue_time) / 1e6);
    if (!G.quiet)
        LOG_INFO("RELEASE id=%llu client=%s held=%.1fms%s", (unsigned long long)it->id,
                 it->client_id, (double)cage_timespec_diff_ns(at, &it->enqueue_time) / 1e6,
                 G.down_in < 0 ? " (audit mode: no downstream)" : "");
    forward_downstream(it);
}

static void h_drop(const QueueItem *it, void *ctx)
{
    char rule[96];
    (void)ctx;
    telemetry_emit(G.tel, TEL_DROP, it, 0.0);
    sanitize(it->matched_rule, rule, sizeof(rule), 64);
    LOG_WARN("DROP    id=%llu client=%s status=%s score=%d reason=\"%s\"",
             (unsigned long long)it->id, it->client_id, status_str(it->status),
             it->threat_score, rule);
}

/* ------------------------------------------------------------ downstream */

static pid_t spawn_downstream(char *const argv[], int *in_fd, int *out_fd)
{
    int pin[2], pout[2];
    pid_t pid;

    if (pipe(pin) != 0 || pipe(pout) != 0) {
        LOG_ERROR("pipe: %s", strerror(errno));
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        LOG_ERROR("fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        sigset_t all;
        dup2(pin[0], 0);
        dup2(pout[1], 1);
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
        sigemptyset(&all);
        sigprocmask(SIG_SETMASK, &all, NULL);     /* undo our signal blocking */
        signal(SIGPIPE, SIG_DFL);
        execvp(argv[0], argv);
        fprintf(stderr, "the_cage: cannot execute '%s': %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    close(pin[0]);
    close(pout[1]);
    fcntl(pin[1], F_SETFD, FD_CLOEXEC);
    fcntl(pout[0], F_SETFD, FD_CLOEXEC);
    *in_fd = pin[1];
    *out_fd = pout[0];
    return pid;
}

/* Reassemble the child's stdout into whole lines so they can never interleave
 * with the Cage's own replies on the client connection. */
static void *down_reader(void *arg)
{
    char *line = malloc(DOWN_LINE_MAX + 1);
    char chunk[8192];
    size_t len = 0;
    bool overflow = false;
    ssize_t n;
    (void)arg;
    if (!line)
        return NULL;

    while ((n = read(G.down_out, chunk, sizeof(chunk))) != 0) {
        ssize_t i;
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (i = 0; i < n; i++) {
            if (chunk[i] == '\n') {
                if (!overflow && len > 0) {
                    line[len++] = '\n';
                    server_send(G.srv, G.client_token, line, len);
                }
                len = 0;
                overflow = false;
            } else if (!overflow) {
                if (len < DOWN_LINE_MAX)
                    line[len++] = chunk[i];
                else {
                    overflow = true;
                    LOG_ERROR("downstream line exceeds %u bytes; discarded", DOWN_LINE_MAX);
                }
            }
        }
    }
    free(line);
    return NULL;
}

static void stop_child(void)
{
    int status, waited = 0;
    if (G.child <= 0)
        return;
    if (G.down_in >= 0) {                         /* EOF on its stdin is the polite request */
        close(G.down_in);
        G.down_in = -1;
    }
    while (waited < 2000 && waitpid(G.child, &status, WNOHANG) == 0) {
        nap_ms(50);
        waited += 50;
    }
    if (waited >= 2000) {
        kill(G.child, SIGTERM);
        for (waited = 0; waited < 2000 && waitpid(G.child, &status, WNOHANG) == 0; waited += 50)
            nap_ms(50);
        if (waited >= 2000) {
            kill(G.child, SIGKILL);
            waitpid(G.child, &status, 0);
        }
    }
    G.child = -1;
}

/* ------------------------------------------------------------------- CLI */

/* 128 random bits from the OS, as 32 hex characters. */
static bool random_token(char *out, size_t cap)
{
    unsigned char raw[16];
    FILE *f;
    size_t i;
    if (cap < 2 * sizeof(raw) + 1)
        return false;
    f = fopen("/dev/urandom", "rb");
    if (!f)
        return false;
    if (fread(raw, 1, sizeof(raw), f) != sizeof(raw)) {
        fclose(f);
        return false;
    }
    fclose(f);
    for (i = 0; i < sizeof(raw); i++)
        snprintf(out + 2 * i, 3, "%02x", raw[i]);
    return true;
}

static void usage(FILE *o)
{
    fputs(
"THE_CAGE " CAGE_VERSION " - temporal-quarantine proxy for AI tool calls (MCP)\n"
"\n"
"usage:\n"
"  the_cage [options] --stdio -- DOWNSTREAM_CMD [ARGS...]   MCP proxy over stdin/stdout\n"
"  the_cage [options] --listen HOST:PORT                    TCP audit mode (no downstream)\n"
"  the_cage [options] --check                               validate the rule files and exit\n"
"  the_cage [options] --inspect 'COMMAND' [--sql]           show the verdict for one command\n"
"  the_cage [options] --inspect-batch FILE|-  [--sql]        one verdict per line (JSON-escaped text); timing summary on stderr\n"
"  the_cage [options] --inspect-sessions FILE|-            replay session<TAB>seconds<TAB>command lines through policy + kill-chain FSM + ledger\n"
"  the_cage [options] --inspect-batch-json FILE|-           same, but one JSON object per line with the canonical text, flags and verdict\n"
"\n"
"options:\n"
"  --rules DIR         directory of *.txt rule files        (default ./rules)\n"
"  --hold-ms N         quarantine window in ms, 1..600000   (default 2000)\n"
"  --per-connection    one threat session per connection instead of per peer IP\n"
"  --mode M            blocklist (default) | allowlist | hybrid; allowlist and hybrid need --allowlist\n"
"  --allowlist FILE    approved command prefixes, one per line (every ; | && & ` $( segment must match)\n"
"  --tools LIST        tool names to inspect, e.g. bash,run_cmd,query_db:sql (default: built-in aliases)\n"
"  --no-fsm            turn the kill-chain state machine off\n"
"  --no-provenance     kill-chain without artifact provenance (fetched vs locally built files); for ablation\n"
"  --caps LIST         capability classes to enforce: all, none, or persist,syswrite,libload,privbit,exfil,evade,credscan,shellarg\n"
"                      (default: all but syswrite)\n"
"  --strict-dynamic    also deny commands with unresolvable $vars / $(..) / `..` / {a,b}\n"
"  --ui PORT           serve the operator dashboard on http://127.0.0.1:PORT (loopback only)\n"
"  --ui-dir DIR        directory holding index.html, style.css, app.js (default ./ui)\n"
"  --ui-token TOKEN    dashboard login token (env CAGE_UI_TOKEN); generated and printed if omitted\n"
"  --listen-token TOKEN  TCP handshake token (env CAGE_LISTEN_TOKEN); generated and printed if omitted\n"
"  --auth-timeout-ms N time a TCP client has to authenticate, 100..60000 (default 5000)\n"
"  --no-auth           turn authentication off (loopback addresses only)\n"
"  --quiet, -q         do not log HOLD / RELEASE lines (DROP lines are always logged)\n"
"  --version, --help\n"
"\n"
"Client-visible traffic is newline-delimited JSON-RPC 2.0. Logs go to stderr; in\n"
"--stdio mode stdout carries protocol traffic only. TCP clients must open with the line\n"
"{\"cage_auth\":\"TOKEN\"}; the dashboard is entered through /?token=TOKEN. Tokens are 16..128\n"
"characters of [A-Za-z0-9._~-]. Exit status of --inspect: 0 allow, 3 deny.\n", o);
}

static bool parse_hostport(const char *s, char *host, size_t hcap, uint16_t *port)
{
    const char *c = strrchr(s, ':');
    char *end;
    long p;
    size_t hl;
    if (!c || c == s)
        return false;
    hl = (size_t)(c - s);
    if (hl >= hcap)
        return false;
    memcpy(host, s, hl);
    host[hl] = '\0';
    if (strcmp(host, "localhost") == 0)
        strcpy(host, "127.0.0.1");
    p = strtol(c + 1, &end, 10);
    if (*end != '\0' || end == c + 1 || p < 0 || p > 65535)
        return false;
    *port = (uint16_t)p;
    return true;
}

static int load_rules(AhoCorasickAutomaton *ac, const char *dir, bool verbose)
{
    RulesStats rs = { 0, 0, 0 };
    if (!rules_load_dir(ac, dir, &rs) || ac->pattern_count == 0) {
        LOG_ERROR("no rules loaded from '%s' (need at least one *.txt rule file); refusing to run unprotected", dir);
        return -1;
    }
    ac_build_failure_links(ac);
    if (!ac->built) {
        LOG_ERROR("%s", "could not build the rule automaton");
        return -1;
    }
    if (verbose || rs.rejected)
        LOG_INFO("rules: %d patterns from %zu files in '%s' (%zu malformed lines skipped)",
                 ac->pattern_count, rs.files, dir, rs.rejected);
    return 0;
}

static int do_inspect(const CagePolicy *pol, const char *cmd, bool sql)
{
    static CageVerdict v;
    char flags[160] = "";
    char phases[160] = "";
    AttackPhase ph[16];
    size_t n, k;
    cage_inspect_policy(pol, cmd, strlen(cmd), sql, &v);
    n = sql ? 0 : fsm_classify_command(v.canonical, strlen(v.canonical), ph, 16);
    for (k = 0; k < n; k++) {
        if (k) strcat(phases, " > ");
        strcat(phases, fsm_phase_name(ph[k]));
    }

    if (v.canon_flags & CANON_FLAG_QUOTES)  strcat(flags, "quotes ");
    if (v.canon_flags & CANON_FLAG_ESCAPES) strcat(flags, "escapes ");
    if (v.canon_flags & CANON_FLAG_IFS)     strcat(flags, "ifs ");
    if (v.canon_flags & CANON_FLAG_ANSI_C)  strcat(flags, "ansi-c ");
    if (v.canon_flags & CANON_FLAG_EMPTY)   strcat(flags, "empty-expansion ");
    if (v.canon_flags & CANON_FLAG_WRAPPER) strcat(flags, "wrapper ");
    if (v.canon_flags & CANON_FLAG_PATH)    strcat(flags, "path ");
    if (v.canon_flags & CANON_FLAG_DYNAMIC) strcat(flags, "dynamic ");
    if (v.canon_flags & CANON_FLAG_BRACE)   strcat(flags, "brace ");

    printf("verdict:   %s\n", v.deny ? "DENY" : "ALLOW");
    printf("score:     %d\n", v.score);
    printf("severity:  %d\n", v.severity);
    if (v.deny)
        printf("rule:      %s\nreason:    %s\n", v.rule, v.reason);
    printf("evasion:   %s\n", flags[0] ? flags : "none");
    printf("phases:    %s\n", phases[0] ? phases : "none");
    printf("canonical: %s\n", v.canonical);
    return v.deny ? 3 : 0;
}

/*
 * Offline batch mode: each input line is the CONTENT of a JSON string (escapes
 * allowed, no surrounding quotes) holding one command. Prints "ALLOW" or
 * "DENY<TAB>rule" per line on stdout, and one JSON summary line on stderr with
 * the per-call inspection latency (monotonic clock around cage_inspect_policy
 * only) and the wall time of the whole loop. Used by bench/compare_baselines.py.
 */
static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* Peak resident set of THIS process in KiB: VmHWM where /proc exists (it belongs to the post-exec
 * address space; getrusage's ru_maxrss also counts the pre-exec image a parent forked), else ru_maxrss. */
static long peak_rss_kb(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char l[128];
    long kb = -1;
    if (f) {
        while (fgets(l, sizeof(l), f))
            if (strncmp(l, "VmHWM:", 6) == 0) { kb = strtol(l + 6, NULL, 10); break; }
        fclose(f);
    }
    if (kb < 0) {
        struct rusage ru;
        if (getrusage(RUSAGE_SELF, &ru) == 0)
#ifdef __APPLE__
            kb = (long)(ru.ru_maxrss / 1024);
#else
            kb = (long)ru.ru_maxrss;
#endif
    }
    return kb;
}

static void put_json_str(const char *s)
{
    fputc('"', stdout);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') printf("\\%c", (char)c);
        else if (c == '\n') fputs("\\n", stdout);
        else if (c < 0x20 || c >= 0x7f) printf("\\u%04x", c);
        else fputc((char)c, stdout);
    }
    fputc('"', stdout);
}

/* json_out: print one JSON object per line ({canon, flags, deny, rule}) instead of ALLOW/DENY. */
static int do_batch(const CagePolicy *pol, const char *path, bool sql, bool json_out)
{
    static CageVerdict v;
    static char line[4 * MAX_PAYLOAD_LEN], cmd[MAX_PAYLOAD_LEN];
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
    uint64_t *lat = NULL, loop0, loop1;
    size_t n = 0, cap = 0, denied = 0, bad = 0;
    struct timespec ts;

    if (!f) {
        LOG_ERROR("cannot open '%s'", path);
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &ts);
    loop0 = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line), cl = 0;
        McpSpan sp;
        uint64_t t0, t1;
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r'))
            line[--l] = '\0';
        sp.ptr = line;
        sp.len = l;
        if (!mcp_unescape(&sp, cmd, sizeof(cmd), &cl)) {
            bad++;
            fputs(json_out ? "{\"error\":\"bad escape or too long\"}\n" : "ERROR\tbad escape or too long\n", stdout);
            continue;
        }
        clock_gettime(CLOCK_MONOTONIC, &ts);
        t0 = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        cage_inspect_policy(pol, cmd, cl, sql, &v);
        clock_gettime(CLOCK_MONOTONIC, &ts);
        t1 = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        if (n == cap) {
            uint64_t *t = realloc(lat, (cap ? cap * 2 : 4096) * sizeof(*lat));
            if (!t) { free(lat); return 1; }
            lat = t;
            cap = cap ? cap * 2 : 4096;
        }
        lat[n++] = t1 - t0;
        if (v.deny) denied++;
        if (json_out) {
            fputs("{\"canon\":", stdout);
            put_json_str(v.canonical);
            printf(",\"flags\":%u,\"deny\":%s,\"rule\":", v.canon_flags, v.deny ? "true" : "false");
            put_json_str(v.rule);
            fputs("}\n", stdout);
        } else if (v.deny) printf("DENY\t%s\n", v.rule);
        else fputs("ALLOW\n", stdout);
    }
    clock_gettime(CLOCK_MONOTONIC, &ts);
    loop1 = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    if (f != stdin) fclose(f);
    fflush(stdout);
    if (n > 0) {
        qsort(lat, n, sizeof(*lat), cmp_u64);
        fprintf(stderr,
                "{\"n\":%zu,\"denied\":%zu,\"errors\":%zu,\"peak_rss_kb\":%ld,\"loop_ns\":%llu,\"p50_ns\":%llu,\"p95_ns\":%llu,"
                "\"p99_ns\":%llu,\"max_ns\":%llu}\n",
                n, denied, bad, peak_rss_kb(), (unsigned long long)(loop1 - loop0), (unsigned long long)lat[n / 2],
                (unsigned long long)lat[n * 95 / 100], (unsigned long long)lat[n * 99 / 100],
                (unsigned long long)lat[n - 1]);
    }
    free(lat);
    return 0;
}

/*
 * Replay command sequences through the same per-command decision the Inspector makes
 * (policy, kill-chain FSM, threat ledger), with a simulated clock so a 10-minute
 * campaign replays instantly. Input, one command per line:  session<TAB>seconds<TAB>escaped-command
 * Output, one JSON object per input line. A session that is already quarantined is
 * refused before inspection, as the server does. Rate limiting is not applied.
 */
static int do_sessions(const CagePolicy *pol, const char *path, bool sql, bool use_fsm)
{
    static CageVerdict v;
    static char line[4 * MAX_PAYLOAD_LEN], cmd[MAX_PAYLOAD_LEN];
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
    SessionLedger *ledger = session_ledger_init();

    if (!f || !ledger) {
        LOG_ERROR("cannot open '%s'", path);
        if (f && f != stdin) fclose(f);
        if (ledger) session_ledger_destroy(ledger);
        return 1;
    }
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line), cl = 0;
        char *t1, *t2, *endp;
        long secs;
        McpSpan sp;
        SessionInfo info[8];
        size_t ni, k;
        const char *phase = "IDLE";
        bool deny, was_q;
        const char *rule;

        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r'))
            line[--l] = '\0';
        t1 = strchr(line, '\t');
        t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
        if (!t2) { fputs("{\"error\":\"want session<TAB>seconds<TAB>command\"}\n", stdout); continue; }
        *t1 = '\0';
        *t2 = '\0';
        secs = strtol(t1 + 1, &endp, 10);
        if (*endp != '\0' || secs < 0 || strlen(line) >= 64) {
            fputs("{\"error\":\"bad session or time\"}\n", stdout);
            continue;
        }
        sp.ptr = t2 + 1;
        sp.len = strlen(t2 + 1);
        if (!mcp_unescape(&sp, cmd, sizeof(cmd), &cl)) {
            fputs("{\"error\":\"bad escape or too long\"}\n", stdout);
            continue;
        }
        was_q = session_is_quarantined(ledger, line);
        if (was_q) {
            deny = true;
            rule = "session quarantined";
        } else {
            cage_inspect_session(pol, ledger, line, use_fsm, cmd, cl, sql, (time_t)secs, &v);
            deny = v.deny;
            rule = v.rule;
        }
        ni = session_snapshot(ledger, info, sizeof(info) / sizeof(info[0]), (time_t)secs);
        for (k = 0; k < ni; k++)
            if (strcmp(info[k].client_id, line) == 0)
                phase = fsm_phase_name(info[k].phase);
        fputs("{\"deny\":", stdout);
        fputs(deny ? "true" : "false", stdout);
        fputs(",\"rule\":", stdout);
        put_json_str(rule);
        printf(",\"score\":%d,\"quarantined\":%s,\"phase\":\"%s\",\"pre_quarantined\":%s}\n",
               session_get_threat_score(ledger, line), session_is_quarantined(ledger, line) ? "true" : "false",
               phase, was_q ? "true" : "false");
    }
    if (f != stdin) fclose(f);
    fflush(stdout);
    session_ledger_destroy(ledger);
    return 0;
}

int main(int argc, char **argv)
{
    const char *rules_dir = "rules", *listen_spec = NULL, *inspect_cmd = NULL, *ui_dir = "ui";
    long ui_port = -1;
    const char *listen_tok = NULL, *ui_tok = NULL;
    char gen_listen[40] = "", gen_ui[40] = "";
    bool no_auth = false;
    int auth_timeout_ms = 0;
    bool stdio_mode = false, per_conn = false, strict = false, check = false, sql = false;
    CageMode mode = CAGE_MODE_BLOCKLIST;
    const char *allow_file = NULL, *tools_spec = NULL, *batch_file = NULL;
    bool batch_json = false;
    const char *sessions_file = NULL;
    Allowlist *allow = NULL;
    McpToolSet tools;
    bool no_fsm = false, no_prov = false;
    unsigned caps = CAP_DEFAULT;
    CagePolicy pol;
    char **down_argv = NULL;
    char host[64];
    uint16_t port = 0;
    AhoCorasickAutomaton *ac;
    CageConfig cfg;
    CageServer *srv;
    sigset_t sigs;
    pthread_t reader;
    bool have_reader = false;
    ServerStats st;
    int i, rc = 0;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            if (i + 1 < argc) down_argv = &argv[i + 1];
            break;
        } else if (strcmp(a, "--stdio") == 0)          stdio_mode = true;
        else if (strcmp(a, "--per-connection") == 0)   per_conn = true;
        else if (strcmp(a, "--strict-dynamic") == 0)   strict = true;
        else if (strcmp(a, "--quiet") == 0 || strcmp(a, "-q") == 0) G.quiet = true;
        else if (strcmp(a, "--check") == 0)            check = true;
        else if (strcmp(a, "--sql") == 0)              sql = true;
        else if (strcmp(a, "--no-fsm") == 0)           no_fsm = true;
        else if (strcmp(a, "--no-provenance") == 0)    no_prov = true;
        else if (strcmp(a, "--caps") == 0 && i + 1 < argc) {
            if (!cap_parse(argv[++i], &caps)) { fprintf(stderr, "bad --caps list '%s'\n", argv[i]); return 2; }
        }
        else if (strcmp(a, "--inspect-sessions") == 0 && i + 1 < argc) sessions_file = argv[++i];
        else if (strcmp(a, "--inspect-batch") == 0 && i + 1 < argc) batch_file = argv[++i];
        else if (strcmp(a, "--inspect-batch-json") == 0 && i + 1 < argc) { batch_file = argv[++i]; batch_json = true; }
        else if (strcmp(a, "--mode") == 0 && i + 1 < argc) {
            if (!cage_mode_parse(argv[++i], &mode)) {
                fprintf(stderr, "the_cage: --mode must be blocklist, allowlist or hybrid\n");
                return 2;
            }
        }
        else if (strcmp(a, "--allowlist") == 0 && i + 1 < argc) allow_file = argv[++i];
        else if (strcmp(a, "--tools") == 0 && i + 1 < argc)     tools_spec = argv[++i];
        else if (strcmp(a, "--version") == 0)        { printf("the_cage %s\n", CAGE_VERSION); return 0; }
        else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) { usage(stdout); return 0; }
        else if (strcmp(a, "--rules") == 0 && i + 1 < argc)    rules_dir = argv[++i];
        else if (strcmp(a, "--listen") == 0 && i + 1 < argc)   listen_spec = argv[++i];
        else if (strcmp(a, "--inspect") == 0 && i + 1 < argc)  inspect_cmd = argv[++i];
        else if (strcmp(a, "--ui-dir") == 0 && i + 1 < argc)   ui_dir = argv[++i];
        else if (strcmp(a, "--ui-token") == 0 && i + 1 < argc)     ui_tok = argv[++i];
        else if (strcmp(a, "--listen-token") == 0 && i + 1 < argc) listen_tok = argv[++i];
        else if (strcmp(a, "--no-auth") == 0)                      no_auth = true;
        else if (strcmp(a, "--auth-timeout-ms") == 0 && i + 1 < argc) {
            char *end;
            long v = strtol(argv[++i], &end, 10);
            if (*end != '\0' || v < 100 || v > 60000) {
                fprintf(stderr, "the_cage: --auth-timeout-ms must be 100..60000\n");
                return 2;
            }
            auth_timeout_ms = (int)v;
        }
        else if (strcmp(a, "--ui") == 0 && i + 1 < argc) {
            char *end;
            ui_port = strtol(argv[++i], &end, 10);
            if (*end != '\0' || ui_port < 0 || ui_port > 65535) {
                fprintf(stderr, "the_cage: --ui expects a port 0..65535\n");
                return 2;
            }
        } else if (strcmp(a, "--hold-ms") == 0 && i + 1 < argc) {
            char *end;
            long v = strtol(argv[++i], &end, 10);
            if (*end != '\0' || v < 1 || v > 600000) {
                fprintf(stderr, "the_cage: --hold-ms must be 1..600000\n");
                return 2;
            }
            G.hold_ms = (int)v;
        } else {
            fprintf(stderr, "the_cage: unknown or incomplete option '%s' (see --help)\n", a);
            return 2;
        }
    }

    if (stdio_mode && listen_spec) { fprintf(stderr, "the_cage: choose --stdio or --listen, not both\n"); return 2; }
    if (down_argv && !stdio_mode)  { fprintf(stderr, "the_cage: a downstream command requires --stdio\n"); return 2; }
    if (!stdio_mode && !listen_spec && !check && !inspect_cmd) {
        if (down_argv) stdio_mode = true;
        else           listen_spec = "127.0.0.1:7878";
    }
    if (listen_spec && !parse_hostport(listen_spec, host, sizeof(host), &port)) {
        fprintf(stderr, "the_cage: --listen expects IPV4:PORT (e.g. 127.0.0.1:7878)\n");
        return 2;
    }

    /* ---- authentication policy ------------------------------------------------ */
    if (!listen_tok) listen_tok = getenv("CAGE_LISTEN_TOKEN");
    if (!ui_tok)     ui_tok = getenv("CAGE_UI_TOKEN");
    if (listen_tok && !*listen_tok) listen_tok = NULL;
    if (ui_tok && !*ui_tok)         ui_tok = NULL;
    if (no_auth) {
        if (listen_tok || ui_tok) {
            fprintf(stderr, "the_cage: --no-auth conflicts with a token option\n");
            return 2;
        }
        if (listen_spec && strncmp(host, "127.", 4) != 0) {
            fprintf(stderr, "the_cage: --no-auth is only allowed on loopback (127.x.x.x) addresses\n");
            return 2;
        }
    } else {
        if ((listen_tok && !server_auth_token_valid(listen_tok)) || (ui_tok && !server_auth_token_valid(ui_tok))) {
            fprintf(stderr, "the_cage: tokens must be %d..%d characters of [A-Za-z0-9._~-]\n",
                    SERVER_AUTH_TOKEN_MIN, SERVER_AUTH_TOKEN_MAX);
            return 2;
        }
        if (listen_spec && !listen_tok) {
            if (!random_token(gen_listen, sizeof(gen_listen))) { fprintf(stderr, "the_cage: no random source\n"); return 1; }
            listen_tok = gen_listen;
        }
        if (ui_port >= 0 && !ui_tok) {
            if (!random_token(gen_ui, sizeof(gen_ui))) { fprintf(stderr, "the_cage: no random source\n"); return 1; }
            ui_tok = gen_ui;
        }
    }

    if (mode != CAGE_MODE_BLOCKLIST && !allow_file) {
        fprintf(stderr, "the_cage: --mode %s needs --allowlist FILE\n", cage_mode_name(mode));
        return 2;
    }
    if (mode == CAGE_MODE_BLOCKLIST && allow_file) {
        fprintf(stderr, "the_cage: --allowlist has no effect in blocklist mode; use --mode allowlist or hybrid\n");
        return 2;
    }
    mcp_toolset_default(&tools);
    if (tools_spec && !mcp_toolset_parse(&tools, tools_spec)) {
        fprintf(stderr, "the_cage: bad --tools list (use name[,name...][:shell|:sql], at most %d names)\n",
                MCP_TOOLSET_MAX);
        return 2;
    }

    ac = ac_init();
    if (!ac || load_rules(ac, rules_dir, check) != 0)
        return 1;
    if (mode != CAGE_MODE_BLOCKLIST) {
        size_t added = 0;
        allow = allowlist_create();
        if (!allow || !allowlist_load_file(allow, allow_file, &added)) {
            LOG_ERROR("cannot read allowlist '%s'", allow_file);
            allowlist_destroy(allow);
            ac_destroy(ac);
            return 1;
        }
        if (added == 0) {
            LOG_ERROR("allowlist '%s' has no entries: that would deny every command", allow_file);
            allowlist_destroy(allow);
            ac_destroy(ac);
            return 1;
        }
        if (check)
            LOG_INFO("allowlist: %zu prefixes from '%s' (mode %s)", added, allow_file, cage_mode_name(mode));
    }
    if (check) { allowlist_destroy(allow); ac_destroy(ac); return 0; }
    memset(&pol, 0, sizeof(pol));
    pol.rules = ac;
    pol.mode = mode;
    pol.allowlist = allow;
    pol.strict_dynamic = strict;
    pol.caps = caps;
    if (no_prov)
        pol.disable |= CAGE_NO_PROVENANCE;
    if (sessions_file) {
        rc = do_sessions(&pol, sessions_file, sql, !no_fsm);
        allowlist_destroy(allow);
        ac_destroy(ac);
        return rc;
    }
    if (batch_file) {
        rc = do_batch(&pol, batch_file, sql, batch_json);
        allowlist_destroy(allow);
        ac_destroy(ac);
        return rc;
    }
    if (inspect_cmd) {
        rc = do_inspect(&pol, inspect_cmd, sql);
        allowlist_destroy(allow);
        ac_destroy(ac);
        return rc;
    }

    /* Block INT/TERM in every thread; main collects them with sigtimedwait. */
    sigemptyset(&sigs);
    sigaddset(&sigs, SIGINT);
    sigaddset(&sigs, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &sigs, NULL);
    signal(SIGPIPE, SIG_IGN);

    if (down_argv) {                               /* fork before any thread exists */
        G.child = spawn_downstream(down_argv, &G.down_in, &G.down_out);
        if (G.child < 0)
            return 1;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.bind_addr = listen_spec ? host : NULL;
    cfg.port = port;
    cfg.hold_ms = G.hold_ms;
    cfg.per_connection_sessions = per_conn;
    cfg.strict_dynamic = strict;
    cfg.rules = ac;
    cfg.mode = mode;
    cfg.allowlist = allow;
    cfg.tools = &tools;
    cfg.disable_fsm = no_fsm;
    cfg.disable_provenance = no_prov;
    cfg.caps = caps;
    cfg.auth_token = listen_spec ? listen_tok : NULL;
    cfg.auth_timeout_ms = auth_timeout_ms;
    cfg.hooks.on_verified = h_verified;
    cfg.hooks.on_release = h_release;
    cfg.hooks.on_drop = h_drop;

    srv = server_create(&cfg);
    if (!srv) {
        LOG_ERROR("cannot start the server%s", listen_spec ? " (is the address/port available?)" : "");
        stop_child();
        return 1;
    }
    G.srv = srv;
    if (!server_start(srv)) {
        LOG_ERROR("%s", "cannot start server threads");
        server_destroy(srv);
        stop_child();
        return 1;
    }

    if (ui_port >= 0) {
        G.tel = telemetry_create((uint16_t)ui_port, ui_dir, G.hold_ms, srv, ui_tok);
        if (!G.tel || !telemetry_start(G.tel)) {
            LOG_ERROR("%s", "cannot start the dashboard (port busy, or ui files missing?)");
            server_stop(srv);
            server_destroy(srv);
            telemetry_destroy(G.tel);
            G.tel = NULL;
            stop_child();
            return 1;
        }
        if (!ui_tok)
            LOG_WARN("dashboard: http://127.0.0.1:%u/ (authentication disabled)", (unsigned)telemetry_port(G.tel));
        else if (gen_ui[0])
            LOG_INFO("dashboard: http://127.0.0.1:%u/?token=%s", (unsigned)telemetry_port(G.tel), gen_ui);
        else
            LOG_INFO("dashboard: http://127.0.0.1:%u/?token=<your --ui-token>", (unsigned)telemetry_port(G.tel));
    }

    if (stdio_mode) {
        if (!server_add_stream_t(srv, STDIN_FILENO, STDOUT_FILENO, "stdio", &G.client_token)) {
            LOG_ERROR("%s", "cannot attach stdin/stdout");
            server_destroy(srv);
            stop_child();
            return 1;
        }
        if (G.down_out >= 0 && pthread_create(&reader, NULL, down_reader, NULL) == 0)
            have_reader = true;
        LOG_INFO("proxying stdio -> '%s' (hold %d ms)", down_argv ? down_argv[0] : "(audit only)", G.hold_ms);
    } else {
        LOG_INFO("listening on %s:%u (hold %d ms, audit mode: released commands are logged, not executed)",
                 host, (unsigned)server_port(srv), G.hold_ms);
        if (!cfg.auth_token)
            LOG_WARN("%s", "TCP authentication disabled (--no-auth)");
        else if (gen_listen[0])
            LOG_INFO("TCP clients must first send {\"cage_auth\":\"%s\"}  (generated token)", gen_listen);
        else
            LOG_INFO("%s", "TCP clients must first send {\"cage_auth\":\"<your --listen-token>\"}");
        if (strncmp(host, "127.", 4) != 0)
            LOG_WARN("bound to a non-loopback address and there is NO authentication");
    }

    for (;;) {                                     /* supervise */
        struct timespec ts = { 0, 100 * 1000000L };
        int sig = sigtimedwait(&sigs, NULL, &ts);
        int status;
        if (sig > 0) { LOG_INFO("signal %d: shutting down", sig); break; }
        if (G.child > 0 && waitpid(G.child, &status, WNOHANG) == G.child) {
            LOG_INFO("downstream exited; shutting down");
            G.child = -1;
            break;
        }
        if (stdio_mode && !server_client_active(srv, G.client_token)) {
            LOG_INFO("client closed stdin; shutting down");
            break;
        }
    }

    server_stop(srv);                              /* drops anything still held */
    telemetry_stop(G.tel);                         /* after: the drops above are still reported */
    stop_child();
    if (have_reader)
        pthread_join(reader, NULL);
    if (G.down_out >= 0)
        close(G.down_out);

    server_get_stats(srv, &st);
    LOG_INFO("summary: received=%llu held=%llu released=%llu passed=%llu dropped(signature/entropy=%llu malformed=%llu "
             "rate=%llu quarantine=%llu cancelled=%llu disconnect=%llu shutdown=%llu) early-releases=%llu",
             (unsigned long long)st.received, (unsigned long long)st.held,
             (unsigned long long)st.released, (unsigned long long)st.passed_through,
             (unsigned long long)st.dropped_malicious, (unsigned long long)st.dropped_malformed,
             (unsigned long long)st.dropped_rate_limit, (unsigned long long)st.dropped_quarantine,
             (unsigned long long)st.dropped_cancelled, (unsigned long long)st.dropped_disconnect,
             (unsigned long long)st.dropped_shutdown, (unsigned long long)st.release_early);
    if (st.auth_failures)
        LOG_WARN("%llu TCP connection(s) failed authentication", (unsigned long long)st.auth_failures);
    server_destroy(srv);
    telemetry_destroy(G.tel);
    allowlist_destroy(allow);
    ac_destroy(ac);
    return rc;
}
