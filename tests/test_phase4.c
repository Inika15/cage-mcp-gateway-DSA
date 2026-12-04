#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "aho_corasick.h"
#include "common.h"
#include "mcp_parser.h"
#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef LATE_TOL_MS
#define LATE_TOL_MS 10 /* allowed lateness of a release vs its deadline */
#endif

static int checks = 0;
static pthread_mutex_t chk_lock = PTHREAD_MUTEX_INITIALIZER;
#define CHECK(cond)                                                          \
    do {                                                                     \
        pthread_mutex_lock(&chk_lock); checks++; pthread_mutex_unlock(&chk_lock); \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static void sleep_ms(long ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

static double ms_between(const struct timespec *a, const struct timespec *b)
{
    return (double)cage_timespec_diff_ns(b, a) / 1e6;
}

/* ------------------------------------------------------- event recorder */

enum { EV_VER = 0, EV_REL = 1, EV_DROP = 2 };
#define MAX_EV 1024

typedef struct {
    int kind;
    uint64_t id, token;
    PayloadStatus status;
    int score;
    char rule[64], head[160];
    struct timespec enq, at;
} Ev;

typedef struct {
    pthread_mutex_t m;
    Ev ev[MAX_EV];
    int n;
} Rec;

static void rec_add(Rec *r, int kind, const QueueItem *it, const struct timespec *at)
{
    pthread_mutex_lock(&r->m);
    if (r->n < MAX_EV) {
        Ev *e = &r->ev[r->n++];
        memset(e, 0, sizeof(*e));
        e->kind = kind; e->id = it->id; e->token = it->conn_token;
        e->status = it->status; e->score = it->threat_score;
        e->enq = it->enqueue_time;
        snprintf(e->rule, sizeof(e->rule), "%.63s", it->matched_rule);
        snprintf(e->head, sizeof(e->head), "%.159s", it->raw_payload);
        if (at) e->at = *at;
    }
    pthread_mutex_unlock(&r->m);
}

static void on_ver(const QueueItem *it, void *c) { rec_add((Rec *)c, EV_VER, it, NULL); }
static void on_rel(const QueueItem *it, const struct timespec *at, void *c) { rec_add((Rec *)c, EV_REL, it, at); }
static void on_drp(const QueueItem *it, void *c) { rec_add((Rec *)c, EV_DROP, it, NULL); }

static int rec_count(Rec *r, int kind)
{
    int i, n = 0;
    pthread_mutex_lock(&r->m);
    for (i = 0; i < r->n; i++) n += (r->ev[i].kind == kind);
    pthread_mutex_unlock(&r->m);
    return n;
}

static bool wait_count(Rec *r, int kind, int want, int timeout_ms)
{
    int waited = 0;
    while (rec_count(r, kind) < want) {
        if (waited >= timeout_ms) return false;
        sleep_ms(2);
        waited += 2;
    }
    return true;
}

/* nth (0-based) event of `kind` whose head contains `sub` (NULL = any) */
static bool rec_get(Rec *r, int kind, const char *sub, int nth, Ev *out)
{
    int i;
    bool ok = false;
    pthread_mutex_lock(&r->m);
    for (i = 0; i < r->n; i++) {
        if (r->ev[i].kind != kind || (sub && !strstr(r->ev[i].head, sub)))
            continue;
        if (nth-- == 0) { *out = r->ev[i]; ok = true; break; }
    }
    pthread_mutex_unlock(&r->m);
    return ok;
}

/* ------------------------------------------------------------- fixture */

typedef struct {
    CageServer *s;
    Rec rec;
    AhoCorasickAutomaton *ac;
    uint16_t port;
} Fx;

static void fx_up(Fx *f, int hold_ms, bool per_conn, bool strict, bool tcp)
{
    CageConfig cfg;
    memset(f, 0, sizeof(*f));
    pthread_mutex_init(&f->rec.m, NULL);

    f->ac = ac_init();
    CHECK(f->ac);
    CHECK(ac_insert_pattern(f->ac, "rm -rf /", SEVERITY_CRITICAL));
    CHECK(ac_insert_pattern(f->ac, "/etc/shadow", SEVERITY_CRITICAL));
    CHECK(ac_insert_pattern(f->ac, "/etc/passwd", SEVERITY_SUSPICIOUS));
    CHECK(ac_insert_pattern(f->ac, "drop table", SEVERITY_CRITICAL));   /* lowercase: used for SQL */
    CHECK(ac_insert_pattern(f->ac, "sudo", SEVERITY_WARNING));
    ac_build_failure_links(f->ac);

    memset(&cfg, 0, sizeof(cfg));
    cfg.bind_addr = tcp ? "127.0.0.1" : NULL;
    cfg.hold_ms = hold_ms;
    cfg.per_connection_sessions = per_conn;
    cfg.strict_dynamic = strict;
    cfg.rules = f->ac;
    cfg.hooks.on_verified = on_ver;
    cfg.hooks.on_release = on_rel;
    cfg.hooks.on_drop = on_drp;
    cfg.hooks.ctx = &f->rec;

    f->s = server_create(&cfg);
    CHECK(f->s);
    CHECK(server_start(f->s));
    f->port = server_port(f->s);
    CHECK(!tcp || f->port != 0);
}

static void fx_down(Fx *f)
{
    server_stop(f->s);
    server_stop(f->s);                  /* idempotent */
    server_destroy(f->s);
    ac_destroy(f->ac);
}

/* -------------------------------------------------------- test clients */

typedef struct { int fd; char buf[8192]; size_t len; bool eof; } Conn;

static int dial(uint16_t port)
{
    struct sockaddr_in sa;
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    CHECK(fd >= 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    CHECK(connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static void conn_open(Conn *c, uint16_t port)
{
    memset(c, 0, sizeof(*c));
    c->fd = dial(port);
}

static void send_str(int fd, const char *s)
{
    size_t n = strlen(s), off = 0;
    while (off < n) {
        ssize_t w = send(fd, s + off, n - off, MSG_NOSIGNAL);
        CHECK(w > 0);
        off += (size_t)w;
    }
}

/* One '\n'-terminated line (without the newline). False on timeout or EOF. */
static bool recv_line(Conn *c, char *line, size_t cap, int timeout_ms)
{
    struct timespec t0, now;
    cage_now_monotonic(&t0);
    for (;;) {
        char *nl = memchr(c->buf, '\n', c->len);
        long left;
        struct pollfd pf;
        ssize_t n;
        if (nl) {
            size_t l = (size_t)(nl - c->buf);
            size_t cp = l < cap - 1 ? l : cap - 1;
            memcpy(line, c->buf, cp);
            line[cp] = '\0';
            memmove(c->buf, nl + 1, c->len - l - 1);
            c->len -= l + 1;
            return true;
        }
        if (c->eof) return false;
        cage_now_monotonic(&now);
        left = timeout_ms - (long)ms_between(&t0, &now);
        if (left <= 0) return false;
        pf.fd = c->fd; pf.events = POLLIN; pf.revents = 0;
        if (poll(&pf, 1, (int)left) <= 0) return false;
        n = read(c->fd, c->buf + c->len, sizeof(c->buf) - c->len);
        if (n <= 0) { c->eof = true; continue; }
        c->len += (size_t)n;
    }
}

static void mk_call(char *o, size_t cap, int id, const char *tool, const char *cmd_json)
{
    snprintf(o, cap,
             "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"tools/call\",\"params\":"
             "{\"name\":\"%s\",\"arguments\":{\"command\":\"%s\"}}}\n", id, tool, cmd_json);
}

static void sync_to_second(void)
{
    for (;;) {
        struct timespec t;
        clock_gettime(CLOCK_MONOTONIC, &t);
        if (t.tv_nsec >= 20000000L && t.tv_nsec <= 80000000L) return;
        sleep_ms(1);
    }
}

/* ==================================================================== tests */

static void test_hold_accuracy(void)
{
    Fx f; Conn c; char msg[512], line[256];
    int i; double worst = 0; Ev e; ServerStats st;
    uint64_t last_id = 0;

    fx_up(&f, 2000, true, false, true);          /* the spec's real 2000 ms window */
    conn_open(&c, f.port);
    for (i = 0; i < 5; i++) {
        mk_call(msg, sizeof(msg), 100 + i, "bash", "ls -la /home/user");
        send_str(c.fd, msg);
        sleep_ms(100);
    }
    CHECK(wait_count(&f.rec, EV_REL, 5, 4500));
    for (i = 0; i < 5; i++) {
        double held, late;
        char tag[32];
        snprintf(tag, sizeof(tag), "\"id\":%d,", 100 + i);
        CHECK(rec_get(&f.rec, EV_REL, tag, 0, &e));      /* FIFO: j-th release is message j */
        CHECK(e.status == STATUS_RELEASED && e.id > last_id);
        last_id = e.id;
        held = ms_between(&e.enq, &e.at);
        late = held - 2000.0;
        CHECK(held >= 2000.0);                           /* never early */
        CHECK(late <= LATE_TOL_MS);
        if (late > worst) worst = late;
    }
    CHECK(!recv_line(&c, line, sizeof(line), 50));       /* a released command gets no error */
    server_get_stats(f.s, &st);
    CHECK(st.held == 5 && st.released == 5 && st.release_early == 0);
    printf("  hold accuracy    OK  (5 x 2000 ms holds; worst lateness %.3f ms, tolerance %d ms)\n",
           worst, LATE_TOL_MS);
    close(c.fd);
    fx_down(&f);
}

static void test_malicious_drop(void)
{
    Fx f; Conn c; char msg[512], line[512]; Ev e; ServerStats st;
    struct timespec t0, t1;

    fx_up(&f, 400, true, false, true);
    conn_open(&c, f.port);
    mk_call(msg, sizeof(msg), 7, "bash", "rm -rf /");
    cage_now_monotonic(&t0);
    send_str(c.fd, msg);
    CHECK(recv_line(&c, line, sizeof(line), 1000));
    cage_now_monotonic(&t1);
    CHECK(ms_between(&t0, &t1) < 150.0);                 /* denial is immediate, not after the hold */
    CHECK(strstr(line, "\"id\":7,") && strstr(line, "-32001") &&
          strstr(line, "[THE_CAGE] Execution denied: Destructive signature matched."));
    CHECK(!strstr(line, "rm -rf"));                      /* never leaks the rule */
    CHECK(wait_count(&f.rec, EV_DROP, 1, 500));
    CHECK(rec_get(&f.rec, EV_DROP, NULL, 0, &e));
    CHECK(e.status == STATUS_DROPPED_MALICIOUS && strcmp(e.rule, "rm -rf /") == 0 && e.score >= 10);
    sleep_ms(500);
    CHECK(rec_count(&f.rec, EV_REL) == 0);
    server_get_stats(f.s, &st);
    CHECK(st.dropped_malicious == 1 && st.released == 0);
    printf("  malicious drop   OK  (denied in %.2f ms, never released)\n", ms_between(&t0, &t1));
    close(c.fd);
    fx_down(&f);
}

static void test_evasions_on_wire(void)
{
    static const char *cmds[] = {
        "b\\u0061sh -c \\\"r''m -rf /\\\"",              /* JSON escape + shell quoting + wrapper */
        "r\\\"\\\"m -rf /",                              /* quote splitting                       */
        "cat${IFS}/tmp/../etc/shadow",                   /* IFS + path traversal                  */
        "c$@at /etc//shadow",                            /* empty expansion + path normalisation  */
        "$'\\\\x72\\\\x6d' -rf /",                       /* ANSI-C quoting                        */
        "echo ok;\\n rm -rf /",                          /* hidden behind a newline               */
    };
    size_t i;
    Fx f;
    fx_up(&f, 400, true, false, true);
    for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        Conn c; char msg[512], line[512];
        conn_open(&c, f.port);                           /* fresh session each time */
        mk_call(msg, sizeof(msg), (int)i + 1, "terminal", cmds[i]);
        send_str(c.fd, msg);
        if (!recv_line(&c, line, sizeof(line), 1000) || !strstr(line, "-32001")) {
            fprintf(stderr, "evasion not blocked: %s\n  reply: %s\n", cmds[i], line);
            CHECK(!"evasion passed");
        }
        close(c.fd);
    }
    /* duplicate "arguments" key and duplicate "command" key */
    {
        Conn c; char line[512];
        conn_open(&c, f.port);
        send_str(c.fd, "{\"jsonrpc\":\"2.0\",\"id\":50,\"method\":\"tools/call\",\"params\":{\"name\":\"bash\","
                       "\"arguments\":{\"command\":\"ls\",\"command\":\"rm -rf /\"}}}\n");
        CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "\"id\":50,") && strstr(line, "-32001"));
        close(c.fd);
        conn_open(&c, f.port);
        send_str(c.fd, "{\"jsonrpc\":\"2.0\",\"id\":51,\"method\":\"tools/call\",\"params\":{\"name\":\"bash\","
                       "\"arguments\":{\"c\":\"ls\"},\"arguments\":{\"c\":\"rm -rf /\"}}}\n");
        CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-32600"));   /* duplicate key => malformed */
        close(c.fd);
    }
    sleep_ms(500);
    CHECK(rec_count(&f.rec, EV_REL) == 0);
    printf("  wire evasions    OK  (8 evasion variants denied, 0 released)\n");
    fx_down(&f);
}

static void test_ordering_and_passthrough(void)
{
    Fx f; Conn c; char msg[512], line[256]; Ev e1, e2; ServerStats st;
    struct timespec t0;

    fx_up(&f, 400, true, false, true);

    /* a lone non-tool message is not held at all */
    conn_open(&c, f.port);
    cage_now_monotonic(&t0);
    send_str(c.fd, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\"}\n");
    CHECK(wait_count(&f.rec, EV_REL, 1, 1000));
    CHECK(rec_get(&f.rec, EV_REL, "tools/list", 0, &e1));
    CHECK(ms_between(&e1.enq, &e1.at) < 50.0);
    server_get_stats(f.s, &st);
    CHECK(st.passed_through == 1 && st.held == 0);

    /* a notification arriving after a held call must not overtake it */
    mk_call(msg, sizeof(msg), 10, "bash", "ls");
    send_str(c.fd, msg);
    send_str(c.fd, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":10}}\n");
    CHECK(wait_count(&f.rec, EV_REL, 3, 2000));
    CHECK(rec_get(&f.rec, EV_REL, "\"id\":10,", 0, &e1));
    CHECK(rec_get(&f.rec, EV_REL, "notifications/cancelled", 0, &e2));
    CHECK(e1.id < e2.id);
    CHECK(cage_timespec_diff_ns(&e2.at, &e1.at) >= 0);           /* released after the call, in order */
    CHECK(ms_between(&e1.enq, &e1.at) >= 400.0);

    /* the downstream tool's response travels back over the same connection */
    {
        const char *resp = "{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{}}\n";
        CHECK(server_send(f.s, e1.token, resp, strlen(resp)));
    }
    CHECK(recv_line(&c, line, sizeof(line), 500) && strstr(line, "\"result\""));
    close(c.fd);
    sleep_ms(30);
    CHECK(!server_send(f.s, e1.token, "x\n", 2));                /* stale token after disconnect */
    printf("  ordering         OK  (pass-through immediate; FIFO preserved behind a held call)\n");
    fx_down(&f);
}

static void test_rate_limit(void)
{
    Fx f; Conn c; char msg[512], line[512]; int i, rl = 0; ServerStats st;

    fx_up(&f, 300, true, false, true);
    conn_open(&c, f.port);
    sync_to_second();                                           /* burst sits inside one 1 s window */
    for (i = 0; i < 20; i++) {
        mk_call(msg, sizeof(msg), 200 + i, "bash", "ls");
        send_str(c.fd, msg);
    }
    while (recv_line(&c, line, sizeof(line), 400))
        if (strstr(line, "-32002")) rl++;
    CHECK(rl == 5);
    CHECK(wait_count(&f.rec, EV_REL, 15, 1500));
    CHECK(rec_count(&f.rec, EV_REL) == 15);
    sleep_ms(1000);                                             /* window rolls over */
    mk_call(msg, sizeof(msg), 300, "bash", "ls");
    send_str(c.fd, msg);
    CHECK(wait_count(&f.rec, EV_REL, 16, 1500));
    server_get_stats(f.s, &st);
    CHECK(st.dropped_rate_limit == 5);
    printf("  rate limit       OK  (15 allowed, 5 limited per window; quota restored after rollover)\n");
    close(c.fd);
    fx_down(&f);
}

static void test_quarantine(void)
{
    Fx f; Conn a, b, d; char msg[512], line[512];

    fx_up(&f, 300, false, false, true);                         /* sessions keyed by peer IP */
    conn_open(&a, f.port);
    mk_call(msg, sizeof(msg), 1, "bash", "cat /etc/shadow");
    send_str(a.fd, msg);
    CHECK(recv_line(&a, line, sizeof(line), 1000) && strstr(line, "-32001"));
    CHECK(session_is_quarantined(server_ledger(f.s), "127.0.0.1"));

    mk_call(msg, sizeof(msg), 2, "bash", "ls");                 /* benign, same connection */
    send_str(a.fd, msg);
    CHECK(recv_line(&a, line, sizeof(line), 1000) && strstr(line, "\"id\":2,") && strstr(line, "-32003"));

    conn_open(&b, f.port);                                      /* reconnect does not shed the ban */
    send_str(b.fd, msg);
    CHECK(recv_line(&b, line, sizeof(line), 1000) && strstr(line, "-32003"));
    close(a.fd);
    close(b.fd);

    session_release_quarantine(server_ledger(f.s), "127.0.0.1"); /* operator review */
    conn_open(&d, f.port);
    send_str(d.fd, msg);
    CHECK(wait_count(&f.rec, EV_REL, 1, 1500));
    close(d.fd);

    /* warnings accumulate too: 10 x severity-1 matches reach the threshold */
    session_release_quarantine(server_ledger(f.s), "127.0.0.1");
    {
        Conn w; int i;
        conn_open(&w, f.port);
        for (i = 0; i < 10; i++) {
            mk_call(msg, sizeof(msg), 400 + i, "bash", "sudo ls");
            send_str(w.fd, msg);
        }
        sleep_ms(100);
        CHECK(session_is_quarantined(server_ledger(f.s), "127.0.0.1"));
        close(w.fd);
    }
    printf("  quarantine       OK  (ban survives reconnect; operator release works; warnings accumulate)\n");
    fx_down(&f);
}

static void test_cancel_and_revocation(void)
{
    Fx f; Conn c; char msg[512], line[512]; Ev v; ServerStats st;
    struct timespec t0, t1;

    /* 1. operator cancels a held command */
    fx_up(&f, 800, true, false, true);
    conn_open(&c, f.port);
    mk_call(msg, sizeof(msg), 3, "bash", "ls");
    send_str(c.fd, msg);
    CHECK(wait_count(&f.rec, EV_VER, 1, 1000));
    CHECK(rec_get(&f.rec, EV_VER, NULL, 0, &v));
    sleep_ms(100);
    cage_now_monotonic(&t0);
    CHECK(server_cancel(f.s, v.id));
    CHECK(recv_line(&c, line, sizeof(line), 500));
    cage_now_monotonic(&t1);
    CHECK(strstr(line, "\"id\":3,") && strstr(line, "Cancelled by operator"));
    CHECK(ms_between(&t0, &t1) < 50.0);
    sleep_ms(900);
    CHECK(rec_count(&f.rec, EV_REL) == 0);
    server_get_stats(f.s, &st);
    CHECK(st.dropped_cancelled == 1);
    CHECK(!server_cancel(f.s, v.id));            /* already dropped: nothing left to revoke */
    CHECK(!server_cancel(f.s, 0));
    CHECK(!server_cancel(f.s, 987654321u));      /* never existed */
    printf("  cancel           OK  (held command revoked %.2f ms after server_cancel)\n", ms_between(&t0, &t1));
    close(c.fd);
    fx_down(&f);

    /* 2. the session turns malicious while an earlier command is still held */
    fx_up(&f, 600, true, false, true);
    conn_open(&c, f.port);
    mk_call(msg, sizeof(msg), 1, "bash", "ls");
    send_str(c.fd, msg);
    CHECK(wait_count(&f.rec, EV_VER, 1, 1000));
    mk_call(msg, sizeof(msg), 2, "bash", "cat /etc/shadow");
    send_str(c.fd, msg);
    CHECK(recv_line(&c, line, sizeof(line), 500) && strstr(line, "\"id\":2,") && strstr(line, "-32001"));
    CHECK(recv_line(&c, line, sizeof(line), 1500) && strstr(line, "\"id\":1,") && strstr(line, "-32003"));
    CHECK(rec_count(&f.rec, EV_REL) == 0);                     /* the earlier, once-benign call died too */
    close(c.fd);
    fx_down(&f);

    /* 3. a client that disconnects takes its held commands with it */
    fx_up(&f, 400, true, false, true);
    conn_open(&c, f.port);
    mk_call(msg, sizeof(msg), 1, "bash", "ls");
    send_str(c.fd, msg);
    CHECK(wait_count(&f.rec, EV_VER, 1, 1000));
    close(c.fd);
    sleep_ms(700);
    server_get_stats(f.s, &st);
    CHECK(rec_count(&f.rec, EV_REL) == 0 && st.dropped_disconnect == 1);
    printf("  revocation       OK  (quarantine-during-hold and disconnect both drop held commands)\n");
    fx_down(&f);
}

static void test_framing_over_tcp(void)
{
    Fx f; Conn c; char msg[512], line[512], big[6000]; size_t i;

    fx_up(&f, 200, true, false, true);

    /* byte-at-a-time delivery of a request containing braces/escapes in a string */
    conn_open(&c, f.port);
    mk_call(msg, sizeof(msg), 1, "bash", "echo \\\"}{\\\\\\\" ok");
    for (i = 0; msg[i]; i++) {
        char one[2] = { msg[i], 0 };
        send_str(c.fd, one);
    }
    /* two messages in a single write */
    {
        char two[2048], m2[512];
        mk_call(msg, sizeof(msg), 2, "bash", "ls");
        mk_call(m2, sizeof(m2), 3, "bash", "pwd");
        snprintf(two, sizeof(two), "  \n%s\n\n%s", msg, m2);
        send_str(c.fd, two);
    }
    CHECK(wait_count(&f.rec, EV_REL, 3, 2000));
    CHECK(rec_count(&f.rec, EV_DROP) == 0);
    close(c.fd);

    /* oversize message: error reply, then the connection is closed */
    conn_open(&c, f.port);
    memset(big, 'a', sizeof(big));
    memcpy(big, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":\"", 47);
    big[sizeof(big) - 3] = '"'; big[sizeof(big) - 2] = '}'; big[sizeof(big) - 1] = '\0';
    send_str(c.fd, big);
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-32600") && strstr(line, "too large"));
    CHECK(!recv_line(&c, line, sizeof(line), 500) && c.eof);
    close(c.fd);

    /* garbage and mismatched brackets */
    conn_open(&c, f.port);
    send_str(c.fd, "GET / HTTP/1.1\r\n");
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-32700"));
    CHECK(!recv_line(&c, line, sizeof(line), 500) && c.eof);
    close(c.fd);
    conn_open(&c, f.port);
    send_str(c.fd, "{\"a\":[}\n");
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-32700"));
    close(c.fd);

    /* syntactically framed but invalid JSON-RPC: answered, connection stays up */
    conn_open(&c, f.port);
    send_str(c.fd, "{\"jsonrpc\":\"1.0\",\"id\":5,\"method\":\"x\"}\n");
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-32600") && strstr(line, "\"id\":null"));
    mk_call(msg, sizeof(msg), 6, "bash", "ls");
    send_str(c.fd, msg);
    CHECK(wait_count(&f.rec, EV_REL, 4, 1500));
    close(c.fd);

    {
        ServerStats st;
        server_get_stats(f.s, &st);
        CHECK(st.protocol_errors == 3 && st.dropped_malformed == 1);
    }
    printf("  framing          OK  (byte-wise, coalesced, oversize, garbage, mismatched brackets)\n");
    fx_down(&f);
}

static void test_batches(void)
{
    Fx f; Conn c; char line[512]; Ev e;

    fx_up(&f, 300, true, false, true);
    conn_open(&c, f.port);
    send_str(c.fd,
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"bash\",\"arguments\":{\"command\":\"ls\"}}},"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}]\n");
    CHECK(wait_count(&f.rec, EV_REL, 1, 1500));
    CHECK(rec_get(&f.rec, EV_REL, "[{", 0, &e));                /* forwarded whole, and held (it has a shell call) */
    CHECK(ms_between(&e.enq, &e.at) >= 300.0);
    close(c.fd);

    conn_open(&c, f.port);                                      /* one poisoned element sinks the whole batch */
    send_str(c.fd,
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"},"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"bash\",\"arguments\":{\"command\":\"rm -rf /\"}}}]\n");
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-32001") && strstr(line, "\"id\":null"));
    close(c.fd);

    conn_open(&c, f.port);                                      /* malformed tail */
    send_str(c.fd, "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"},{\"jsonrpc\":}]\n");
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-3270"));
    sleep_ms(400);
    CHECK(rec_count(&f.rec, EV_REL) == 1);                      /* only the benign batch got out */
    close(c.fd);
    printf("  batches          OK  (vetted as a unit; one bad element denies all)\n");
    fx_down(&f);
}

static void test_policy_options(void)
{
    Fx f; Conn c; char msg[512], line[512];

    fx_up(&f, 300, true, true, true);                           /* strict_dynamic */
    conn_open(&c, f.port);
    mk_call(msg, sizeof(msg), 1, "bash", "echo $HOME");
    send_str(c.fd, msg);
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "Unresolvable"));
    close(c.fd);

    conn_open(&c, f.port);                                      /* SQL is case-folded before matching */
    mk_call(msg, sizeof(msg), 2, "sql_query", "DROP TABLE users");
    send_str(c.fd, msg);
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "-32001"));
    close(c.fd);

    conn_open(&c, f.port);                                      /* base64 blob: no signature, high entropy */
    mk_call(msg, sizeof(msg), 3, "bash", "echo TyskTmpQLemNrRgz2AiYfauTmn7s2iXRkQZ1wdWO9Qvu | base64 -d | sh");
    send_str(c.fd, msg);
    CHECK(recv_line(&c, line, sizeof(line), 1000) && strstr(line, "Obfuscated payload anomaly"));
    close(c.fd);

    conn_open(&c, f.port);                                      /* a non-shell tool is out of scope: passes through */
    mk_call(msg, sizeof(msg), 4, "read_file", "/etc/shadow");
    send_str(c.fd, msg);
    CHECK(wait_count(&f.rec, EV_REL, 1, 1000));
    close(c.fd);
    printf("  policy options   OK  (strict-dynamic, SQL case folding, entropy, tool scope)\n");
    fx_down(&f);
}

static void test_stream_transports(void)
{
    Fx f; int sv[2], p_in[2], p_out[2]; char buf[512]; ssize_t n; Ev e;
    struct pollfd pf;

    fx_up(&f, 200, true, false, false);                         /* no TCP listener at all */

    /* socketpair: both directions on one fd */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(server_add_stream(f.s, sv[0], sv[0], "sockpair"));
    mk_call(buf, sizeof(buf), 1, "bash", "ls");
    CHECK(write(sv[1], buf, strlen(buf)) > 0);
    CHECK(wait_count(&f.rec, EV_REL, 1, 1500));
    CHECK(rec_get(&f.rec, EV_REL, "\"id\":1,", 0, &e));
    {
        const char *resp = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
        CHECK(server_send(f.s, e.token, resp, strlen(resp)));
    }
    n = read(sv[1], buf, sizeof(buf) - 1);
    CHECK(n > 0);
    buf[n] = '\0';
    CHECK(strstr(buf, "\"result\"") != NULL);

    /* two pipes: the stdin/stdout shape used by stdio MCP */
    CHECK(pipe(p_in) == 0 && pipe(p_out) == 0);
    CHECK(server_add_stream(f.s, p_in[0], p_out[1], "stdio"));
    mk_call(buf, sizeof(buf), 2, "bash", "rm -rf /");
    CHECK(write(p_in[1], buf, strlen(buf)) > 0);
    pf.fd = p_out[0]; pf.events = POLLIN; pf.revents = 0;
    CHECK(poll(&pf, 1, 1000) == 1);
    n = read(p_out[0], buf, sizeof(buf) - 1);
    CHECK(n > 0);
    buf[n] = '\0';
    CHECK(strstr(buf, "\"id\":2,") && strstr(buf, "-32001"));

    fx_down(&f);
    close(sv[0]); close(sv[1]);
    close(p_in[0]); close(p_in[1]); close(p_out[0]); close(p_out[1]);
    printf("  stream fds       OK  (socketpair and stdin/stdout-style pipes)\n");
}

static void test_shutdown_drops_held(void)
{
    Fx f; Conn c[3]; char msg[512], line[512]; int i; ServerStats st;

    fx_up(&f, 5000, true, false, true);
    for (i = 0; i < 3; i++) {
        conn_open(&c[i], f.port);
        mk_call(msg, sizeof(msg), i + 1, "bash", "ls");
        send_str(c[i].fd, msg);
    }
    CHECK(wait_count(&f.rec, EV_VER, 3, 1500));
    server_stop(f.s);                                           /* must not release anything */
    for (i = 0; i < 3; i++) {
        CHECK(recv_line(&c[i], line, sizeof(line), 1000) && strstr(line, "shutting down"));
        close(c[i].fd);
    }
    server_get_stats(f.s, &st);
    CHECK(st.dropped_shutdown == 3 && st.released == 0 && rec_count(&f.rec, EV_REL) == 0);
    printf("  shutdown         OK  (3 held commands dropped and answered, none released)\n");
    fx_down(&f);
}

/* ---- concurrent clients ---- */

typedef struct { uint16_t port; int idx; int benign_group; int errors; } Worker;

static void *worker(void *arg)
{
    Worker *w = arg;
    Conn c; char msg[512], line[512]; int i, n_rep = 0;

    conn_open(&c, w->port);
    if (w->benign_group) {
        for (i = 0; i < 10; i++) {
            mk_call(msg, sizeof(msg), i + 1, "bash", "ls -la");
            send_str(c.fd, msg);
        }
        send_str(c.fd, "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/list\"}\n");
        send_str(c.fd, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
        sleep_ms(700);                              /* let the holds elapse */
    } else {
        for (i = 0; i < 6; i++) {
            mk_call(msg, sizeof(msg), i + 1, "bash", "cat /etc/shadow");
            send_str(c.fd, msg);
        }
        while (n_rep < 6 && recv_line(&c, line, sizeof(line), 2000)) {
            n_rep++;
            if (n_rep == 1 && !strstr(line, "-32001")) w->errors++;
            if (n_rep > 1 && !strstr(line, "-32003")) w->errors++;
        }
        if (n_rep != 6) w->errors++;
    }
    close(c.fd);
    return NULL;
}

static void test_concurrency(void)
{
    enum { NW = 8 };
    Fx f; pthread_t th[NW]; Worker w[NW]; int i; ServerStats st;
    double avg_us;

    fx_up(&f, 250, true, false, true);
    for (i = 0; i < NW; i++) {
        w[i].port = f.port; w[i].idx = i; w[i].benign_group = i < NW / 2; w[i].errors = 0;
        CHECK(pthread_create(&th[i], NULL, worker, &w[i]) == 0);
    }
    for (i = 0; i < NW; i++) {
        pthread_join(th[i], NULL);
        CHECK(w[i].errors == 0);
    }
    CHECK(wait_count(&f.rec, EV_REL, 48, 3000));
    server_get_stats(f.s, &st);
    /* 4 benign clients x 12 messages released; 4 hostile clients: 1 denied + 5 banned each */
    CHECK(st.received == 72 && st.released == 48);
    CHECK(st.held == 40 && st.passed_through == 8);
    CHECK(st.dropped_malicious == 4 && st.dropped_quarantine == 20);
    CHECK(st.release_early == 0);
    CHECK(st.released + st.dropped_malicious + st.dropped_quarantine + st.dropped_rate_limit +
          st.dropped_malformed + st.dropped_cancelled + st.dropped_disconnect +
          st.dropped_shutdown == st.received);                  /* every message accounted for */
    avg_us = (double)st.inspect_ns_total / (double)st.inspected / 1000.0;
    CHECK(avg_us < 800.0);                                      /* spec: < 0.8 ms per payload */
    printf("  concurrency      OK  (8 clients, 72 msgs fully accounted; inspect avg %.1f us, max %.1f us)\n",
           avg_us, (double)st.inspect_ns_max / 1000.0);
    fx_down(&f);
}

int main(void)
{
    printf("THE_CAGE Phase 4 tests\n");
    test_malicious_drop();
    test_evasions_on_wire();
    test_ordering_and_passthrough();
    test_framing_over_tcp();
    test_batches();
    test_policy_options();
    test_stream_transports();
    test_cancel_and_revocation();
    test_shutdown_drops_held();
    test_quarantine();
    test_rate_limit();
    test_concurrency();
    test_hold_accuracy();
    printf("All %d checks passed.\n", checks);
    return 0;
}
