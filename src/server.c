#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "server.h"

#include "caps.h"
#include "canonicalizer.h"
#include "common.h"
#include "entropy.h"
#include "mcp_parser.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Threat-score weights per rule severity (THREAT_QUARANTINE_THRESHOLD = 10). */
#define SCORE_WARNING     1
#define SCORE_SUSPICIOUS  4
#define SCORE_CRITICAL   10
#define SCORE_ENTROPY     5

/* Client-facing reasons (deliberately generic: never reveal which rule hit). */
#define TXT_SIGNATURE  "Execution denied: Destructive signature matched."
#define TXT_ENTROPY    "Execution denied: Obfuscated payload anomaly."
#define TXT_DYNAMIC    "Execution denied: Unresolvable shell expansion."
#define TXT_OVERSIZE   "Execution denied: Command not fully inspectable."
#define TXT_RATE       "Execution denied: Rate limit exceeded."
#define TXT_QUARANTINE "Execution denied: Session quarantined."
#define TXT_MALFORMED  "Execution denied: Malformed request."
#define TXT_CANCELLED  "Execution denied: Cancelled by operator."
#define TXT_NOT_ALLOWED "Execution denied: Command not on the allowlist."
#define TXT_CAPABILITY "Execution denied: Dangerous capability detected."
#define TXT_KILLCHAIN  "Execution denied: Kill-chain escalation detected."
#define TXT_SHUTDOWN   "Execution denied: Server shutting down."
#define TXT_BUSY       "Server busy: try again."
#define TXT_FRAMING    "Parse error: invalid message framing."
#define TXT_TOO_BIG    "Invalid request: message too large."

/* ================================================================ types */

typedef struct {
    bool     active, dead, owns_fds, is_socket;
    bool     need_auth;            /* TCP client that has not sent a valid handshake yet */
    uint64_t auth_deadline_ms;
    uint32_t gen;
    int      in_fd, out_fd;
    char     name[64];
    char     session[64];
    McpFramer framer;
    char     store[MAX_PAYLOAD_LEN];
} Client;

struct CageServer {
    CageConfig cfg;
    int        hold_ms;

    char   auth_line[SERVER_AUTH_TOKEN_MAX + 24];   /* the exact handshake message */
    size_t auth_len;                                /* 0 => authentication disabled */
    int    auth_timeout_ms;

    CircularQueue *ingress;
    CircularQueue *release_q;
    SessionLedger *ledger;

    int      listen_fd;
    uint16_t port;
    int      wake_r, wake_w;

    Client          clients[SERVER_MAX_CLIENTS];
    pthread_mutex_t clients_lock;
    uint32_t        next_gen;

    pthread_t th_recv, th_insp, th_disp;
    bool      started;

    pthread_mutex_t hold_lock;      /* guards stopping + cancelled[] */
    pthread_cond_t  hold_cv;
    bool            stopping;
    bool            stopped;
    uint64_t        cancelled[SERVER_CANCEL_RING];
    unsigned        cancel_pos;
    uint64_t        held_ids[QUEUE_CAPACITY + 8]; /* ids inside their hold window (guarded by hold_lock) */
    size_t          held_n;

    pthread_mutex_t stats_lock;
    ServerStats     stats;
};

#define STAT_INC(s, f) do { pthread_mutex_lock(&(s)->stats_lock); \
                            (s)->stats.f++; \
                            pthread_mutex_unlock(&(s)->stats_lock); } while (0)

/* ============================================================== helpers */

static void copy_str(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (cap == 0) return;
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool is_stopping(CageServer *s)
{
    bool r;
    pthread_mutex_lock(&s->hold_lock);
    r = s->stopping;
    pthread_mutex_unlock(&s->hold_lock);
    return r;
}

static uint64_t token_of(const Client *c, size_t slot)
{
    return ((uint64_t)c->gen << 32) | (uint64_t)slot;
}

static void to_cond_abstime(const struct timespec *mono, struct timespec *out)
{
#if defined(__APPLE__)
    struct timespec mn, rt;
    int64_t rem;
    clock_gettime(CLOCK_MONOTONIC, &mn);
    clock_gettime(CLOCK_REALTIME, &rt);
    rem = cage_timespec_diff_ns(mono, &mn);
    if (rem < 0) rem = 0;
    *out = rt;
    out->tv_sec  += (time_t)(rem / NSEC_PER_SEC);
    out->tv_nsec += (long)(rem % NSEC_PER_SEC);
    if (out->tv_nsec >= NSEC_PER_SEC) { out->tv_sec++; out->tv_nsec -= NSEC_PER_SEC; }
#else
    *out = *mono;
#endif
}

/* ============================================================ client I/O */

static bool write_all(Client *c, const char *p, size_t len)
{
    while (len > 0) {
        ssize_t n = c->is_socket ? send(c->out_fd, p, len, MSG_NOSIGNAL)
                                 : write(c->out_fd, p, len);
        if (n < 0) {
            struct pollfd pf;
            if (errno == EINTR)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                return false;
            pf.fd = c->out_fd; pf.events = POLLOUT; pf.revents = 0;
            if (poll(&pf, 1, 100) <= 0)         /* slow reader: give up */
                return false;
            continue;
        }
        p += n;
        len -= (size_t)n;
    }
    return true;
}

bool server_send(CageServer *s, uint64_t token, const char *data, size_t len)
{
    size_t slot = (size_t)(token & 0xFFFFFFFFu);
    uint32_t gen = (uint32_t)(token >> 32);
    bool ok = false;
    Client *c;

    if (!s || !data || slot >= SERVER_MAX_CLIENTS)
        return false;
    pthread_mutex_lock(&s->clients_lock);
    c = &s->clients[slot];
    if (c->active && !c->dead && c->gen == gen) {
        ok = write_all(c, data, len);
        if (!ok)
            c->dead = true;                     /* receiver sweeps and closes it */
    }
    pthread_mutex_unlock(&s->clients_lock);
    return ok;
}

static bool client_alive(CageServer *s, uint64_t token)
{
    size_t slot = (size_t)(token & 0xFFFFFFFFu);
    bool alive;
    if (slot >= SERVER_MAX_CLIENTS)
        return false;
    pthread_mutex_lock(&s->clients_lock);
    alive = s->clients[slot].active && !s->clients[slot].dead &&
            s->clients[slot].gen == (uint32_t)(token >> 32);
    pthread_mutex_unlock(&s->clients_lock);
    return alive;
}

static void wake_receiver(CageServer *s)
{
    char b = 1;
    if (write(s->wake_w, &b, 1) < 0) { /* pipe full => already awake */ }
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

bool server_auth_token_valid(const char *tok)
{
    size_t n, i;
    if (!tok)
        return false;
    n = strlen(tok);
    if (n < SERVER_AUTH_TOKEN_MIN || n > SERVER_AUTH_TOKEN_MAX)
        return false;
    for (i = 0; i < n; i++) {
        char ch = tok[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
              ch == '.' || ch == '_' || ch == '~' || ch == '-'))
            return false;
    }
    return true;
}

/* Compare without an early exit on the first differing byte. */
static bool ct_equal(const char *a, size_t la, const char *b, size_t lb)
{
    unsigned char diff = 0;
    size_t i;
    if (la != lb)
        return false;
    for (i = 0; i < la; i++)
        diff = (unsigned char)(diff | ((unsigned char)a[i] ^ (unsigned char)b[i]));
    return diff == 0;
}

static bool add_client(CageServer *s, int in_fd, int out_fd, const char *name,
                       const char *session, bool owns, bool need_auth, uint64_t *token_out)
{
    size_t i;
    bool ok = false;
    pthread_mutex_lock(&s->clients_lock);
    for (i = 0; i < SERVER_MAX_CLIENTS; i++) {
        Client *c = &s->clients[i];
        int t;
        socklen_t tl = sizeof(t);
        if (c->active)
            continue;
        memset(c, 0, offsetof(Client, framer));
        c->active = true;
        c->owns_fds = owns;
        c->in_fd = in_fd;
        c->out_fd = out_fd;
        c->is_socket = getsockopt(out_fd, SOL_SOCKET, SO_TYPE, &t, &tl) == 0;
        c->gen = ++s->next_gen;
        copy_str(c->name, sizeof(c->name), name);
        copy_str(c->session, sizeof(c->session), session);
        c->need_auth = need_auth && s->auth_len > 0;
        c->auth_deadline_ms = mono_ms() + (uint64_t)s->auth_timeout_ms;
        mcp_framer_init(&c->framer, c->store, sizeof(c->store));
        if (token_out)
            *token_out = token_of(c, i);
        ok = true;
        break;
    }
    pthread_mutex_unlock(&s->clients_lock);
    if (ok)
        wake_receiver(s);
    return ok;
}

bool server_add_stream_t(CageServer *s, int in_fd, int out_fd, const char *name,
                         uint64_t *token_out)
{
    if (!s || in_fd < 0 || out_fd < 0 || !name)
        return false;
    return add_client(s, in_fd, out_fd, name, name, false, false, token_out);
}

bool server_add_stream(CageServer *s, int in_fd, int out_fd, const char *name)
{
    return server_add_stream_t(s, in_fd, out_fd, name, NULL);
}

bool server_client_active(CageServer *s, uint64_t token)
{
    return s && client_alive(s, token);
}

static void close_client_locked(Client *c)
{
    if (!c->active)
        return;
    if (c->owns_fds) {
        close(c->in_fd);
        if (c->out_fd != c->in_fd)
            close(c->out_fd);
    }
    c->active = false;
    c->dead = false;
}

static void mark_dead(CageServer *s, size_t slot)
{
    pthread_mutex_lock(&s->clients_lock);
    if (s->clients[slot].active)
        s->clients[slot].dead = true;
    pthread_mutex_unlock(&s->clients_lock);
}

/* ============================================================== replies */

static void reply_error(CageServer *s, uint64_t token, const McpId *id, int code,
                        const char *text)
{
    char msg[200], out[MAX_PAYLOAD_LEN * 2];
    size_t n;

    snprintf(msg, sizeof(msg), "[THE_CAGE] %s", text);
    n = mcp_format_error(out, sizeof(out) - 1, id, code, msg);
    if (n == 0)
        n = mcp_format_error(out, sizeof(out) - 1, NULL, code, msg);
    if (n == 0)
        return;
    out[n++] = '\n';
    server_send(s, token, out, n);
}

/* Answer a raw wire message: requests get their id echoed, notifications and
 * client-side responses get nothing, unparseable input / batches get id null. */
static void reply_for_raw(CageServer *s, uint64_t token, const char *raw, size_t len,
                          int code, const char *text)
{
    McpMessage m;
    if (mcp_parse(raw, len, &m) == MCP_OK) {
        if (m.kind == MCP_KIND_REQUEST)
            reply_error(s, token, &m.id, code, text);
        return;
    }
    reply_error(s, token, NULL, code, text);
}

/* ============================================================== inspector */

typedef struct {
    bool   deny, hold;
    int    code, score;
    PayloadStatus status;
    const char *text;
    char   rule[128];
} Verdict;

static void set_deny(Verdict *v, int code, PayloadStatus st, const char *text,
                     const char *rule)
{
    if (v->deny)
        return;
    v->deny = true;
    v->code = code;
    v->status = st;
    v->text = text;
    copy_str(v->rule, sizeof(v->rule), rule);
}

static int sev_score(int sev)
{
    return sev >= SEVERITY_CRITICAL ? SCORE_CRITICAL
         : sev >= SEVERITY_SUSPICIOUS ? SCORE_SUSPICIOUS : SCORE_WARNING;
}

/*
 * The content-inspection pipeline, shared by the server and the CLI's
 * --inspect mode: canonicalize -> rule match -> entropy -> (optional)
 * unresolved-expansion policy -> (optional) allowlist.
 */
void cage_inspect_policy(const CagePolicy *pol, const char *text, size_t len, bool sql,
                         CageVerdict *out)
{
    char matched[AC_MATCHED_PATTERN_MAX];
    unsigned fl = 0;
    int sev = 0;
    size_t tl;
    bool hit;
    EntropyHit eh;
    const bool use_rules = pol->mode != CAGE_MODE_ALLOWLIST && pol->rules != NULL;

    memset(out, 0, sizeof(*out));
    if (len >= sizeof(out->canonical)) {
        out->deny = true;
        out->reason = TXT_OVERSIZE;
        copy_str(out->rule, sizeof(out->rule), "command not fully inspectable");
        return;
    }
    memcpy(out->canonical, text, len);
    out->canonical[len] = '\0';
    if (pol->disable & CAGE_NO_CANON) {
        tl = len;
        if (sql) {
            size_t i;
            for (i = 0; i < tl; i++)
                if (out->canonical[i] >= 'A' && out->canonical[i] <= 'Z')
                    out->canonical[i] = (char)(out->canonical[i] - 'A' + 'a');
        }
    } else {
        tl = canon_normalize(out->canonical, len, sql ? CANON_OPT_LOWERCASE : 0, &fl);
    }
    out->canon_flags = fl;
    out->score = canon_threat_weight(fl);

    if (use_rules) {
        /* Search with one trailing blank appended so a rule ending in ' ' anchors
         * at the end of the command; canonical[tl] is the NUL slot, restored below. */
        out->canonical[tl] = ' ';
        hit = ac_search_n(pol->rules, out->canonical, tl + 1, matched, sizeof(matched), &sev);
        out->canonical[tl] = '\0';

        if (hit) {
            out->severity = sev;
            out->score += sev_score(sev);
            if (sev >= SEVERITY_SUSPICIOUS) {
                out->deny = true;
                out->reason = TXT_SIGNATURE;
                copy_str(out->rule, sizeof(out->rule), matched);
            }
        }
        if (!out->deny && pol->caps) {
            char why[96];
            unsigned bit = cap_scan(out->canonical, tl, pol->caps, why, sizeof(why));
            if (bit) {
                out->score += SCORE_SUSPICIOUS;
                out->deny = true;
                out->reason = TXT_CAPABILITY;
                snprintf(out->rule, sizeof(out->rule), "cap:%s %s", cap_name(bit), why);
            }
        }
        if (!out->deny && !(pol->disable & CAGE_NO_ENTROPY) && entropy_scan(out->canonical, tl, &eh)) {
            out->score += SCORE_ENTROPY;
            out->deny = true;
            out->reason = TXT_ENTROPY;
            copy_str(out->rule, sizeof(out->rule), "entropy anomaly");
        }
        if (!out->deny && pol->strict_dynamic && (fl & (CANON_FLAG_DYNAMIC | CANON_FLAG_BRACE))) {
            out->deny = true;
            out->reason = TXT_DYNAMIC;
            copy_str(out->rule, sizeof(out->rule), "unresolvable shell expansion");
        }
    }

    if (!out->deny && pol->mode != CAGE_MODE_BLOCKLIST) {
        char bad[96];
        if (!allowlist_approves(pol->allowlist, out->canonical, tl, bad, sizeof(bad))) {
            char r[128];
            out->deny = true;
            out->reason = TXT_NOT_ALLOWED;
            snprintf(r, sizeof(r), "not allowlisted: %s", bad);
            copy_str(out->rule, sizeof(out->rule), r);
        }
    }
}

void cage_inspect_text(const AhoCorasickAutomaton *rules, const char *text, size_t len,
                       bool sql, bool strict_dynamic, CageVerdict *out)
{
    CagePolicy p;
    memset(&p, 0, sizeof(p));
    p.rules = rules;
    p.strict_dynamic = strict_dynamic;
    cage_inspect_policy(&p, text, len, sql, out);
}

/*
 * One command in the context of its session: the content policy, then the
 * kill-chain FSM (each classified segment moves the session's phase; a forward
 * move inside the window earns a bonus on top of the command's own score), then
 * the ledger. The command is denied if the policy denies it, or if the FSM
 * bonus pushed the session over the quarantine threshold. `now` is monotonic
 * seconds (session_now()); passing it in keeps the FSM deterministic to test.
 */
void cage_inspect_session(const CagePolicy *pol, SessionLedger *ledger, const char *client_id,
                          bool use_fsm, const char *text, size_t len, bool sql, time_t now,
                          CageVerdict *out)
{
    int bonus = 0;
    char chain[128] = "";

    cage_inspect_policy(pol, text, len, sql, out);

    if (use_fsm) {
        FsmEvent ev[16];
        size_t n = fsm_command_events(out->canonical, strlen(out->canonical), ev, 16), k;
        for (k = 0; k < n; k++) {
            FsmStep st;
            if (session_fsm_event(ledger, client_id, &ev[k], !(pol->disable & CAGE_NO_PROVENANCE), now, &st) &&
                st.bonus > 0) {
                bonus += st.bonus;
                if (st.linked == FSM_ORIGIN_REMOTE)
                    snprintf(chain, sizeof(chain), "kill-chain %s->%s (runs fetched %s)", fsm_phase_name(st.from),
                             fsm_phase_name(st.to), ev[k].name);
                else
                    snprintf(chain, sizeof(chain), "kill-chain %s->%s", fsm_phase_name(st.from),
                             fsm_phase_name(st.to));
            }
        }
    }

    if (out->score + bonus > 0)
        session_record_threat(ledger, client_id, out->score + bonus);
    out->score += bonus;
    if (bonus > 0 && !out->deny && session_is_quarantined(ledger, client_id)) {
        out->deny = true;
        out->reason = TXT_KILLCHAIN;
        copy_str(out->rule, sizeof(out->rule), chain);
    }
}

static void inspect_one(CageServer *s, QueueItem *it, const McpMessage *m, Verdict *v)
{
    char text[MAX_PAYLOAD_LEN];
    size_t tl = 0;
    CageVerdict cv;

    if (!mcp_should_inspect(m))
        return;
    v->hold = true;

    if (session_is_quarantined(s->ledger, it->client_id)) {
        set_deny(v, MCP_RPC_QUARANTINED, STATUS_DROPPED_MALICIOUS, TXT_QUARANTINE,
                 "session quarantined");
        return;
    }
    if (!session_check_rate_limit(s->ledger, it->client_id)) {
        set_deny(v, MCP_RPC_RATE_LIMITED, STATUS_DROPPED_RATE_LIMIT, TXT_RATE,
                 "rate limit exceeded");
        return;
    }
    if (!mcp_command_text(m, text, sizeof(text), &tl)) {
        set_deny(v, MCP_RPC_DENIED, STATUS_DROPPED_MALICIOUS, TXT_OVERSIZE,
                 "command not fully inspectable");
        return;
    }

    {
        CagePolicy pol;
        memset(&pol, 0, sizeof(pol));
        pol.rules = s->cfg.rules;
        pol.mode = s->cfg.mode;
        pol.allowlist = s->cfg.allowlist;
        pol.strict_dynamic = s->cfg.strict_dynamic;
        if (s->cfg.disable_provenance)
            pol.disable |= CAGE_NO_PROVENANCE;
        pol.caps = s->cfg.caps;
        cage_inspect_session(&pol, s->ledger, it->client_id,
                             !s->cfg.disable_fsm && m->tool_class == MCP_TOOL_SHELL,
                             text, tl, m->tool_class == MCP_TOOL_SQL, session_now(), &cv);
    }
    copy_str(it->canonical_payload, sizeof(it->canonical_payload), cv.canonical);
    if (cv.deny)
        set_deny(v, MCP_RPC_DENIED, STATUS_DROPPED_MALICIOUS, cv.reason, cv.rule);
    v->score += cv.score;
}

static int code_for_status(McpStatus st)
{
    return (st == MCP_ERR_SYNTAX || st == MCP_ERR_UTF8 || st == MCP_ERR_TRAILING)
               ? MCP_RPC_PARSE_ERROR : MCP_RPC_INVALID_REQUEST;
}

static void count_drop(CageServer *s, const QueueItem *it, int code)
{
    pthread_mutex_lock(&s->stats_lock);
    if (it->status == STATUS_DROPPED_RATE_LIMIT)               s->stats.dropped_rate_limit++;
    else if (code == MCP_RPC_QUARANTINED)                      s->stats.dropped_quarantine++;
    else if (code == MCP_RPC_PARSE_ERROR || code == MCP_RPC_INVALID_REQUEST)
                                                               s->stats.dropped_malformed++;
    else                                                       s->stats.dropped_malicious++;
    pthread_mutex_unlock(&s->stats_lock);
}

static void drop_item(CageServer *s, QueueItem *it, PayloadStatus st, int code,
                      const char *text, const char *rule, bool answer)
{
    it->status = st;
    copy_str(it->matched_rule, sizeof(it->matched_rule), rule);
    if (answer)
        reply_for_raw(s, it->conn_token, it->raw_payload, strlen(it->raw_payload), code, text);
    if (s->cfg.hooks.on_drop)
        s->cfg.hooks.on_drop(it, s->cfg.hooks.ctx);
}

static void held_add(CageServer *s, uint64_t id)
{
    pthread_mutex_lock(&s->hold_lock);
    if (s->held_n < sizeof(s->held_ids) / sizeof(s->held_ids[0]))
        s->held_ids[s->held_n++] = id;
    pthread_mutex_unlock(&s->hold_lock);
}

static void held_remove(CageServer *s, uint64_t id)
{
    size_t i;
    pthread_mutex_lock(&s->hold_lock);
    for (i = 0; i < s->held_n; i++) {
        if (s->held_ids[i] == id) {
            s->held_ids[i] = s->held_ids[--s->held_n];
            break;
        }
    }
    pthread_mutex_unlock(&s->hold_lock);
}

static void inspect_item(CageServer *s, QueueItem *it)
{
    struct timespec t0, t1;
    Verdict v;
    McpMessage m;
    size_t len = strlen(it->raw_payload);
    McpStatus st;
    uint64_t ns;

    cage_now_monotonic(&t0);
    memset(&v, 0, sizeof(v));
    it->status = STATUS_INSPECTING;

    st = mcp_parse(it->raw_payload, len, &m);
    if (st == MCP_OK) {
        if (s->cfg.tools)
            m.tool_class = mcp_toolset_classify(s->cfg.tools, &m.tool_name);
        inspect_one(s, it, &m, &v);
    } else if (st == MCP_ERR_BATCH) {
        size_t cur = 0;
        McpSpan sp;
        McpStatus bs;
        /* The whole batch is vetted before anything is forwarded. */
        while ((bs = mcp_batch_next(it->raw_payload, len, &cur, &sp)) == MCP_OK) {
            McpMessage bm;
            McpStatus es = mcp_parse(sp.ptr, sp.len, &bm);
            if (es != MCP_OK) {
                set_deny(&v, code_for_status(es), STATUS_DROPPED_MALICIOUS, TXT_MALFORMED,
                         mcp_status_str(es));
                break;
            }
            if (s->cfg.tools)
                bm.tool_class = mcp_toolset_classify(s->cfg.tools, &bm.tool_name);
            inspect_one(s, it, &bm, &v);
            if (v.deny)
                break;
        }
        if (!v.deny && bs != MCP_DONE)
            set_deny(&v, code_for_status(bs), STATUS_DROPPED_MALICIOUS, TXT_MALFORMED,
                     mcp_status_str(bs));
    } else {
        set_deny(&v, code_for_status(st), STATUS_DROPPED_MALICIOUS, TXT_MALFORMED,
                 mcp_status_str(st));
    }

    cage_now_monotonic(&t1);
    ns = (uint64_t)cage_timespec_diff_ns(&t1, &t0);
    pthread_mutex_lock(&s->stats_lock);
    s->stats.inspected++;
    s->stats.inspect_ns_total += ns;
    if (ns > s->stats.inspect_ns_max)
        s->stats.inspect_ns_max = ns;
    pthread_mutex_unlock(&s->stats_lock);

    it->threat_score = v.score;
    if (v.deny) {
        it->status = v.status;
        count_drop(s, it, v.code);
        drop_item(s, it, v.status, v.code, v.text, v.rule, true);
        return;
    }

    it->status = STATUS_VERIFIED_WAITING;
    it->target_release_time = it->enqueue_time;          /* pass-through: no hold */
    if (v.hold) {
        cage_timespec_add_ms(&it->target_release_time, s->hold_ms);
        STAT_INC(s, held);
        held_add(s, it->id);
        if (s->cfg.hooks.on_verified)
            s->cfg.hooks.on_verified(it, s->cfg.hooks.ctx);
    } else {
        STAT_INC(s, passed_through);
    }

    if (!queue_requeue(s->release_q, it)) {
        STAT_INC(s, dropped_shutdown);
        drop_item(s, it, STATUS_DROPPED_MALICIOUS, MCP_RPC_DENIED, TXT_SHUTDOWN, "shutdown", true);
    }
}

static void *inspector_main(void *arg)
{
    CageServer *s = arg;
    QueueItem *it = malloc(sizeof(*it));
    if (!it)
        return NULL;
    while (queue_dequeue(s->ingress, it))
        inspect_item(s, it);
    free(it);
    return NULL;
}

/* ============================================================== dispatcher */

typedef enum { REL_OK, REL_CANCELLED, REL_SHUTDOWN } RelResult;

static bool take_cancel_locked(CageServer *s, uint64_t id)
{
    size_t i;
    for (i = 0; i < SERVER_CANCEL_RING; i++) {
        if (s->cancelled[i] == id) {
            s->cancelled[i] = 0;
            return true;
        }
    }
    return false;
}

bool server_cancel(CageServer *s, uint64_t item_id)
{
    size_t i;
    bool found = false;
    if (!s || item_id == 0)
        return false;
    pthread_mutex_lock(&s->hold_lock);
    for (i = 0; i < s->held_n && !found; i++)
        found = s->held_ids[i] == item_id;
    if (!found) {                                 /* unknown, already released or already dropped */
        pthread_mutex_unlock(&s->hold_lock);
        return false;
    }
    s->cancelled[s->cancel_pos++ % SERVER_CANCEL_RING] = item_id;
    pthread_cond_broadcast(&s->hold_cv);
    pthread_mutex_unlock(&s->hold_lock);
    return true;
}

/* Sleep on the monotonic clock until the item's deadline, waking early for
 * cancellation or shutdown. Never returns REL_OK before the deadline. */
static RelResult wait_for_release(CageServer *s, const QueueItem *it)
{
    RelResult r;
    pthread_mutex_lock(&s->hold_lock);
    for (;;) {
        struct timespec now, abs;
        if (s->stopping)                          { r = REL_SHUTDOWN;  break; }
        if (take_cancel_locked(s, it->id))        { r = REL_CANCELLED; break; }
        cage_now_monotonic(&now);
        if (cage_timespec_diff_ns(&it->target_release_time, &now) <= 0) { r = REL_OK; break; }
        to_cond_abstime(&it->target_release_time, &abs);
        pthread_cond_timedwait(&s->hold_cv, &s->hold_lock, &abs);
    }
    pthread_mutex_unlock(&s->hold_lock);
    return r;
}

static void *dispatcher_main(void *arg)
{
    CageServer *s = arg;
    QueueItem *it = malloc(sizeof(*it));
    if (!it)
        return NULL;

    while (queue_dequeue(s->release_q, it)) {
        bool held = cage_timespec_diff_ns(&it->target_release_time, &it->enqueue_time) > 0;
        RelResult r = wait_for_release(s, it);
        if (held)
            held_remove(s, it->id);               /* from here the command can no longer be revoked */

        if (r == REL_SHUTDOWN) {
            STAT_INC(s, dropped_shutdown);
            drop_item(s, it, STATUS_DROPPED_MALICIOUS, MCP_RPC_DENIED, TXT_SHUTDOWN, "shutdown", true);
        } else if (r == REL_CANCELLED) {
            STAT_INC(s, dropped_cancelled);
            drop_item(s, it, STATUS_DROPPED_MALICIOUS, MCP_RPC_DENIED, TXT_CANCELLED, "cancelled", true);
        } else if (!client_alive(s, it->conn_token)) {
            STAT_INC(s, dropped_disconnect);
            drop_item(s, it, STATUS_DROPPED_MALICIOUS, MCP_RPC_DENIED, TXT_CANCELLED,
                      "client disconnected", false);
        } else if (held && session_is_quarantined(s->ledger, it->client_id)) {
            STAT_INC(s, dropped_quarantine);
            drop_item(s, it, STATUS_DROPPED_MALICIOUS, MCP_RPC_QUARANTINED, TXT_QUARANTINE,
                      "session quarantined during hold", true);
        } else {
            struct timespec at;
            cage_now_monotonic(&at);
            it->status = STATUS_RELEASED;
            pthread_mutex_lock(&s->stats_lock);
            s->stats.released++;
            if (held) {
                int64_t late = cage_timespec_diff_ns(&at, &it->target_release_time);
                if (late < 0)
                    s->stats.release_early++;
                else if ((uint64_t)late > s->stats.release_late_ns_max)
                    s->stats.release_late_ns_max = (uint64_t)late;
            }
            pthread_mutex_unlock(&s->stats_lock);
            if (s->cfg.hooks.on_release)
                s->cfg.hooks.on_release(it, &at, s->cfg.hooks.ctx);
        }
    }
    free(it);
    return NULL;
}

/* ================================================================ receiver */

static void submit_message(CageServer *s, const Client *c, size_t slot, QueueItem *it)
{
    /* it->raw_payload already filled by the caller */
    it->conn_token = token_of(c, slot);
    copy_str(it->client_id, sizeof(it->client_id), c->session);
    STAT_INC(s, received);
    if (!queue_enqueue(s->ingress, it)) {
        STAT_INC(s, busy_rejects);
        reply_for_raw(s, it->conn_token, it->raw_payload, strlen(it->raw_payload),
                      MCP_RPC_BUSY, TXT_BUSY);
    }
}

static void client_on_data(CageServer *s, size_t slot, const char *buf, size_t n,
                           QueueItem *it)
{
    Client *c = &s->clients[slot];
    uint64_t token = token_of(c, slot);
    size_t off = 0;

    while (off < n) {
        size_t used = 0;
        McpFrameStatus st = mcp_framer_feed(&c->framer, buf + off, n - off, &used);
        off += used;
        if (st == MCP_FRAME_READY && c->need_auth) {
            /* The first message must be the handshake and nothing else. */
            bool ok = ct_equal(c->framer.buf, c->framer.len, s->auth_line, s->auth_len);
            mcp_framer_reset(&c->framer);
            if (!ok) {
                STAT_INC(s, auth_failures);
                mark_dead(s, slot);               /* no reply: do not help a guesser */
                return;
            }
            c->need_auth = false;
        } else if (st == MCP_FRAME_READY) {
            memset(it, 0, sizeof(*it));
            memcpy(it->raw_payload, c->framer.buf, c->framer.len);   /* len < MAX_PAYLOAD_LEN */
            mcp_framer_reset(&c->framer);
            submit_message(s, c, slot, it);
        } else if (st == MCP_FRAME_NEED_MORE) {
            return;
        } else if (c->need_auth) {
            STAT_INC(s, auth_failures);           /* garbage or oversize before authenticating */
            mark_dead(s, slot);
            return;
        } else {
            STAT_INC(s, protocol_errors);
            reply_error(s, token, NULL,
                        st == MCP_FRAME_OVERFLOW ? MCP_RPC_INVALID_REQUEST : MCP_RPC_PARSE_ERROR,
                        st == MCP_FRAME_OVERFLOW ? TXT_TOO_BIG : TXT_FRAMING);
            mark_dead(s, slot);
            return;
        }
    }
}

static void accept_clients(CageServer *s)
{
    for (;;) {
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        char ip[INET_ADDRSTRLEN], name[64];
        int fd = accept(s->listen_fd, (struct sockaddr *)&sa, &sl);
        int one = 1;

        if (fd < 0)
            return;                                   /* EAGAIN: no more pending */
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (!inet_ntop(AF_INET, &sa.sin_addr, ip, sizeof(ip)))
            copy_str(ip, sizeof(ip), "unknown");
        snprintf(name, sizeof(name), "%s:%u", ip, (unsigned)ntohs(sa.sin_port));
        if (s->auth_len > 0) {                        /* bound the unauthenticated crowd */
            size_t i, pending = 0;
            pthread_mutex_lock(&s->clients_lock);
            for (i = 0; i < SERVER_MAX_CLIENTS; i++)
                if (s->clients[i].active && !s->clients[i].dead && s->clients[i].need_auth)
                    pending++;
            pthread_mutex_unlock(&s->clients_lock);
            if (pending >= SERVER_AUTH_PENDING_MAX) {
                close(fd);
                continue;
            }
        }
        if (!add_client(s, fd, fd, name, s->cfg.per_connection_sessions ? name : ip, true,
                        true, NULL))
            close(fd);                                /* table full */
    }
}

static void *receiver_main(void *arg)
{
    CageServer *s = arg;
    QueueItem *it = malloc(sizeof(*it));
    struct pollfd pf[2 + SERVER_MAX_CLIENTS];
    size_t slot_of[2 + SERVER_MAX_CLIENTS];
    uint32_t gen_of[2 + SERVER_MAX_CLIENTS];
    char rbuf[4096];

    if (!it)
        return NULL;

    while (!is_stopping(s)) {
        size_t nfds = 0, first_client, i;
        int listen_idx = -1, timeout_ms = 3600 * 1000;
        uint64_t now;

        pf[nfds].fd = s->wake_r; pf[nfds].events = POLLIN; pf[nfds].revents = 0; nfds++;
        if (s->listen_fd >= 0) {
            listen_idx = (int)nfds;
            pf[nfds].fd = s->listen_fd; pf[nfds].events = POLLIN; pf[nfds].revents = 0; nfds++;
        }
        first_client = nfds;

        pthread_mutex_lock(&s->clients_lock);
        now = mono_ms();
        for (i = 0; i < SERVER_MAX_CLIENTS; i++) {
            Client *c = &s->clients[i];
            if (c->active && c->dead)
                close_client_locked(c);
            if (c->active && c->need_auth) {
                if (now >= c->auth_deadline_ms) {         /* silent or too slow to authenticate */
                    STAT_INC(s, auth_failures);
                    close_client_locked(c);
                } else if (c->auth_deadline_ms - now < (uint64_t)timeout_ms) {
                    timeout_ms = (int)(c->auth_deadline_ms - now) + 1;
                }
            }
            if (!c->active)
                continue;
            pf[nfds].fd = c->in_fd; pf[nfds].events = POLLIN; pf[nfds].revents = 0;
            slot_of[nfds] = i;
            gen_of[nfds] = c->gen;
            nfds++;
        }
        pthread_mutex_unlock(&s->clients_lock);

        if (poll(pf, (nfds_t)nfds, timeout_ms) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (is_stopping(s))
            break;

        if (pf[0].revents & POLLIN) {
            char drain[64];
            while (read(s->wake_r, drain, sizeof(drain)) > 0) { }
        }
        if (listen_idx >= 0 && (pf[listen_idx].revents & POLLIN))
            accept_clients(s);

        for (i = first_client; i < nfds; i++) {
            Client *c = &s->clients[slot_of[i]];
            ssize_t n;
            if (!(pf[i].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            if (!c->active || c->gen != gen_of[i])
                continue;
            n = read(c->in_fd, rbuf, sizeof(rbuf));
            if (n > 0) {
                client_on_data(s, slot_of[i], rbuf, (size_t)n, it);
            } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                pthread_mutex_lock(&s->clients_lock);
                if (c->active && c->gen == gen_of[i])
                    close_client_locked(c);
                pthread_mutex_unlock(&s->clients_lock);
            }
        }
    }
    free(it);
    return NULL;
}

/* ============================================================== lifecycle */

CageServer *server_create(const CageConfig *cfg)
{
    CageServer *s;
    int p[2];
    pthread_condattr_t ca;

    if (!cfg || !cfg->rules)
        return NULL;
    if (cfg->mode != CAGE_MODE_BLOCKLIST && !cfg->allowlist)
        return NULL;                              /* allowlist/hybrid need an allowlist */
    if (cfg->auth_token && !server_auth_token_valid(cfg->auth_token))
        return NULL;
    s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->cfg = *cfg;
    if (cfg->auth_token) {
        s->auth_len = (size_t)snprintf(s->auth_line, sizeof(s->auth_line), "{\"cage_auth\":\"%s\"}",
                                       cfg->auth_token);
        s->cfg.auth_token = NULL;                 /* keep only the formatted line */
    }
    s->auth_timeout_ms = cfg->auth_timeout_ms > 0 ? cfg->auth_timeout_ms : 5000;
    s->hold_ms = cfg->hold_ms > 0 ? cfg->hold_ms : QUARANTINE_HOLD_MS;
    s->listen_fd = -1;
    s->wake_r = s->wake_w = -1;

    pthread_mutex_init(&s->clients_lock, NULL);
    pthread_mutex_init(&s->hold_lock, NULL);
    pthread_mutex_init(&s->stats_lock, NULL);
    pthread_condattr_init(&ca);
#if !defined(__APPLE__)
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
#endif
    pthread_cond_init(&s->hold_cv, &ca);
    pthread_condattr_destroy(&ca);

    s->ingress = malloc(sizeof(*s->ingress));
    s->release_q = malloc(sizeof(*s->release_q));
    s->ledger = session_ledger_init();
    if (!s->ingress || !s->release_q || !s->ledger || pipe(p) != 0) {
        server_destroy(s);
        return NULL;
    }
    queue_init(s->ingress);
    queue_init(s->release_q);
    s->wake_r = p[0];
    s->wake_w = p[1];
    fcntl(s->wake_r, F_SETFL, fcntl(s->wake_r, F_GETFL, 0) | O_NONBLOCK);
    fcntl(s->wake_w, F_SETFL, fcntl(s->wake_w, F_GETFL, 0) | O_NONBLOCK);

    if (cfg->bind_addr) {
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        int one = 1;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(cfg->port);
        if (inet_pton(AF_INET, cfg->bind_addr, &sa.sin_addr) != 1 ||
            (s->listen_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
            server_destroy(s);
            return NULL;
        }
        setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(s->listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
            listen(s->listen_fd, 64) != 0 ||
            getsockname(s->listen_fd, (struct sockaddr *)&sa, &sl) != 0) {
            server_destroy(s);
            return NULL;
        }
        fcntl(s->listen_fd, F_SETFL, fcntl(s->listen_fd, F_GETFL, 0) | O_NONBLOCK);
        s->port = ntohs(sa.sin_port);
    }
    return s;
}

uint16_t server_port(const CageServer *s) { return s ? s->port : 0; }
SessionLedger *server_ledger(CageServer *s) { return s ? s->ledger : NULL; }

void server_get_stats(CageServer *s, ServerStats *out)
{
    if (!s || !out)
        return;
    pthread_mutex_lock(&s->stats_lock);
    *out = s->stats;
    pthread_mutex_unlock(&s->stats_lock);
}

bool server_start(CageServer *s)
{
    if (!s || s->started)
        return false;
    signal(SIGPIPE, SIG_IGN);
    if (pthread_create(&s->th_disp, NULL, dispatcher_main, s) != 0)
        return false;
    if (pthread_create(&s->th_insp, NULL, inspector_main, s) != 0) {
        queue_close(s->release_q);
        pthread_join(s->th_disp, NULL);
        return false;
    }
    if (pthread_create(&s->th_recv, NULL, receiver_main, s) != 0) {
        queue_close(s->ingress);
        pthread_join(s->th_insp, NULL);
        queue_close(s->release_q);
        pthread_join(s->th_disp, NULL);
        return false;
    }
    s->started = true;
    return true;
}

void server_stop(CageServer *s)
{
    size_t i;
    if (!s)
        return;
    pthread_mutex_lock(&s->hold_lock);
    if (s->stopped) {
        pthread_mutex_unlock(&s->hold_lock);
        return;
    }
    s->stopped = true;
    s->stopping = true;
    pthread_cond_broadcast(&s->hold_cv);
    pthread_mutex_unlock(&s->hold_lock);

    if (s->started) {
        wake_receiver(s);
        pthread_join(s->th_recv, NULL);        /* 1. no more input                  */
        queue_close(s->ingress);
        pthread_join(s->th_insp, NULL);        /* 2. inspector drains what is queued */
        queue_close(s->release_q);
        pthread_join(s->th_disp, NULL);        /* 3. dispatcher DROPS what is held  */
        s->started = false;
    }
    pthread_mutex_lock(&s->clients_lock);
    for (i = 0; i < SERVER_MAX_CLIENTS; i++)
        close_client_locked(&s->clients[i]);
    pthread_mutex_unlock(&s->clients_lock);
    if (s->listen_fd >= 0) {
        close(s->listen_fd);
        s->listen_fd = -1;
    }
}

void server_destroy(CageServer *s)
{
    if (!s)
        return;
    server_stop(s);
    if (s->listen_fd >= 0) close(s->listen_fd);
    if (s->wake_r >= 0) close(s->wake_r);
    if (s->wake_w >= 0) close(s->wake_w);
    if (s->ingress)   { queue_destroy(s->ingress);   free(s->ingress); }
    if (s->release_q) { queue_destroy(s->release_q); free(s->release_q); }
    session_ledger_destroy(s->ledger);
    pthread_cond_destroy(&s->hold_cv);
    pthread_mutex_destroy(&s->hold_lock);
    pthread_mutex_destroy(&s->clients_lock);
    pthread_mutex_destroy(&s->stats_lock);
    free(s);
}
