#include "telemetry.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <strings.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "common.h"

#define TEL_MAX_CONN   32
#define TEL_RING       256
#define TEL_JSON_MAX   900
#define TEL_REQ_MAX    4096
#define TEL_REQ_MS     3000          /* a request must arrive within this long */
#define TEL_REPLAY     64
#define TEL_FILE_MAX   (256 * 1024)

typedef struct {
    uint64_t seq;
    char     json[TEL_JSON_MAX];
    int      len;
} TelEvent;

typedef enum { C_FREE = 0, C_READING, C_SSE } ConnState;

typedef struct {
    int       fd;
    ConnState st;
    char      req[TEL_REQ_MAX];
    int       len;
    uint64_t  deadline_ms;
    uint64_t  last_seq;              /* SSE: last event already sent */
} Conn;

struct Telemetry {
    int         lfd;
    uint16_t    port;
    int         wake[2];
    int         hold_ms;
    uint64_t    t0_ms;               /* creation time; event stamps are relative to it */
    char        ui_dir[512];
    char        token[SERVER_AUTH_TOKEN_MAX + 1];   /* "" => no authentication */
    CageServer *srv;
    pthread_t   th;
    bool        running;
    pthread_mutex_t lock;            /* guards ring + next_seq */
    TelEvent    ring[TEL_RING];
    uint64_t    next_seq;            /* seq of the next event (starts at 1) */
    Conn        conns[TEL_MAX_CONN];
    int         stop_flag;           /* guarded by lock */
};

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* ------------------------------------------------------------------ JSON */

/* Append JSON-escaped text (ASCII only; anything else becomes U+FFFD). */
static size_t json_str(char *d, size_t cap, size_t pos, const char *s, size_t max_chars)
{
    size_t n = 0;
    for (; *s && n < max_chars; s++, n++) {
        unsigned char c = (unsigned char)*s;
        char tmp[8];
        int w;
        if (c == '"' || c == '\\') w = snprintf(tmp, sizeof(tmp), "\\%c", (char)c);
        else if (c < 0x20 || c == 0x7f) w = snprintf(tmp, sizeof(tmp), "\\u%04x", c);
        else if (c >= 0x80) w = snprintf(tmp, sizeof(tmp), "\\ufffd");
        else w = snprintf(tmp, sizeof(tmp), "%c", (char)c);
        if (w < 0 || pos + (size_t)w + 1 >= cap) break;
        memcpy(d + pos, tmp, (size_t)w);
        pos += (size_t)w;
    }
    d[pos] = '\0';
    return pos;
}

static const char *kind_name(TelKind k)
{
    return k == TEL_HOLD ? "hold" : k == TEL_RELEASE ? "release" : "drop";
}

static const char *status_name(PayloadStatus s)
{
    switch (s) {
    case STATUS_PENDING:            return "pending";
    case STATUS_INSPECTING:         return "inspecting";
    case STATUS_VERIFIED_WAITING:   return "verified";
    case STATUS_RELEASED:           return "released";
    case STATUS_DROPPED_MALICIOUS:  return "dropped";
    case STATUS_DROPPED_RATE_LIMIT: return "rate-limited";
    }
    return "unknown";
}

void telemetry_emit(Telemetry *t, TelKind kind, const QueueItem *it, double held_ms)
{
    char buf[TEL_JSON_MAX];
    size_t p;
    TelEvent *e;
    int n;
    if (!t || !it) return;

    p = (size_t)snprintf(buf, sizeof(buf), "{\"type\":\"%s\",\"t\":%llu,\"id\":%llu,\"status\":\"%s\",\"score\":%d,"
                         "\"hold_ms\":%d,\"held_ms\":%.1f,\"client\":\"",
                         kind_name(kind), (unsigned long long)(now_ms() - t->t0_ms), (unsigned long long)it->id, status_name(it->status),
                         it->threat_score, t->hold_ms, held_ms);
    p = json_str(buf, sizeof(buf) - 330, p, it->client_id, 48);
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\",\"cmd\":\"");
    p = json_str(buf, sizeof(buf) - 120, p, it->canonical_payload, 160);
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\",\"rule\":\"");
    p = json_str(buf, sizeof(buf) - 6, p, it->matched_rule, 64);
    n = snprintf(buf + p, sizeof(buf) - p, "\"}");
    if (n < 0 || p + (size_t)n >= sizeof(buf)) return;
    p += (size_t)n;

    pthread_mutex_lock(&t->lock);
    e = &t->ring[t->next_seq % TEL_RING];
    e->seq = t->next_seq++;
    memcpy(e->json, buf, p + 1);
    e->len = (int)p;
    pthread_mutex_unlock(&t->lock);

    if (write(t->wake[1], "x", 1) < 0) { /* pipe full: the thread is already awake */ }
}

/* ------------------------------------------------------------------ HTTP */

static bool send_all(int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {   /* loopback: brief, bounded wait */
                struct pollfd pf = { fd, POLLOUT, 0 };
                if (poll(&pf, 1, 1000) <= 0) return false;
                continue;
            }
            return false;
        }
        p += w;
        n -= (size_t)w;
    }
    return true;
}

static void reply(int fd, int code, const char *reason, const char *ctype, const char *body, size_t blen)
{
    char h[320];
    int n = snprintf(h, sizeof(h),
                     "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                     "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                     "Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'\r\n"
                     "Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
                     code, reason, ctype, blen);
    if (send_all(fd, h, (size_t)n) && blen)
        (void)send_all(fd, body, blen);
}

static void reply_text(int fd, int code, const char *reason, const char *msg)
{
    reply(fd, code, reason, "text/plain; charset=utf-8", msg, strlen(msg));
}

static bool serve_file(Telemetry *t, int fd, const char *name, const char *ctype)
{
    char path[640];
    FILE *f;
    char *buf;
    size_t n;
    snprintf(path, sizeof(path), "%s/%s", t->ui_dir, name);
    f = fopen(path, "rb");
    if (!f) { reply_text(fd, 404, "Not Found", "missing ui file\n"); return false; }
    buf = malloc(TEL_FILE_MAX);
    if (!buf) { fclose(f); reply_text(fd, 500, "Internal Server Error", "oom\n"); return false; }
    n = fread(buf, 1, TEL_FILE_MAX, f);
    fclose(f);
    reply(fd, 200, "OK", ctype, buf, n);
    free(buf);
    return true;
}

/* Case-insensitive header lookup; copies the trimmed value. */
static bool header(const char *req, const char *name, char *out, size_t cap)
{
    size_t nl = strlen(name);
    const char *p = strstr(req, "\r\n");
    while (p) {
        p += 2;
        if (strncasecmp(p, name, nl) == 0 && p[nl] == ':') {
            const char *v = p + nl + 1, *e;
            size_t n;
            while (*v == ' ' || *v == '\t') v++;
            e = strstr(v, "\r\n");
            if (!e) return false;
            n = (size_t)(e - v);
            while (n && (v[n - 1] == ' ' || v[n - 1] == '\t')) n--;
            if (n >= cap) return false;
            memcpy(out, v, n);
            out[n] = '\0';
            return true;
        }
        p = strstr(p, "\r\n");
    }
    return false;
}

static bool ct_eq(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b), i;
    unsigned char d = 0;
    if (la != lb)
        return false;
    for (i = 0; i < la; i++)
        d = (unsigned char)(d | ((unsigned char)a[i] ^ (unsigned char)b[i]));
    return d == 0;
}

/* True if the request proves knowledge of the token (bearer header or cookie). */
static bool request_authed(const Telemetry *t, const char *req)
{
    char hv[512];
    if (t->token[0] == '\0')
        return true;
    if (header(req, "Authorization", hv, sizeof(hv)) && strncmp(hv, "Bearer ", 7) == 0 &&
        ct_eq(hv + 7, t->token))
        return true;
    if (header(req, "Cookie", hv, sizeof(hv))) {
        const char *p = hv;
        while (*p) {
            const char *end = strchr(p, ';');
            size_t n = end ? (size_t)(end - p) : strlen(p);
            char one[SERVER_AUTH_TOKEN_MAX + 16];
            while (n && *p == ' ') { p++; n--; }
            if (n > 8 && n < sizeof(one) && strncmp(p, "cage_ui=", 8) == 0) {
                memcpy(one, p + 8, n - 8);
                one[n - 8] = '\0';
                if (ct_eq(one, t->token))
                    return true;
            }
            if (!end)
                break;
            p = end + 1;
        }
    }
    return false;
}

static bool host_ok(const char *host)
{
    return strncmp(host, "127.0.0.1", 9) == 0 && (host[9] == '\0' || host[9] == ':') ? true
         : strncmp(host, "localhost", 9) == 0 && (host[9] == '\0' || host[9] == ':');
}

static void stats_json(CageServer *srv, char *out, size_t cap)
{
    ServerStats s;
    server_get_stats(srv, &s);
    snprintf(out, cap,
             "{\"received\":%llu,\"inspected\":%llu,\"passed_through\":%llu,\"held\":%llu,\"released\":%llu,"
             "\"dropped_malicious\":%llu,\"dropped_malformed\":%llu,\"dropped_rate_limit\":%llu,"
             "\"dropped_quarantine\":%llu,\"dropped_cancelled\":%llu,\"dropped_disconnect\":%llu,"
             "\"dropped_shutdown\":%llu,\"protocol_errors\":%llu,\"busy_rejects\":%llu,\"auth_failures\":%llu,"
             "\"inspect_ns_total\":%llu,\"inspect_ns_max\":%llu,\"release_early\":%llu,"
             "\"release_late_ns_max\":%llu}",
             (unsigned long long)s.received, (unsigned long long)s.inspected,
             (unsigned long long)s.passed_through, (unsigned long long)s.held,
             (unsigned long long)s.released, (unsigned long long)s.dropped_malicious,
             (unsigned long long)s.dropped_malformed, (unsigned long long)s.dropped_rate_limit,
             (unsigned long long)s.dropped_quarantine, (unsigned long long)s.dropped_cancelled,
             (unsigned long long)s.dropped_disconnect, (unsigned long long)s.dropped_shutdown,
             (unsigned long long)s.protocol_errors, (unsigned long long)s.busy_rejects,
             (unsigned long long)s.auth_failures,
             (unsigned long long)s.inspect_ns_total, (unsigned long long)s.inspect_ns_max,
             (unsigned long long)s.release_early, (unsigned long long)s.release_late_ns_max);
}

#define TEL_SESSIONS_MAX 32

/* {"sessions":[{"id":"..","phase":"RECON","phase_n":1,"score":4,"quarantined":false},...]} */
static void sessions_json(CageServer *srv, char *out, size_t cap)
{
    SessionInfo info[TEL_SESSIONS_MAX];
    size_t n = session_snapshot(server_ledger(srv), info, TEL_SESSIONS_MAX, session_now()), i, p;
    p = (size_t)snprintf(out, cap, "{\"sessions\":[");
    for (i = 0; i < n; i++) {
        size_t before = p;
        if (i) out[p++] = ',';
        p += (size_t)snprintf(out + p, cap - p, "{\"id\":\"");
        p = json_str(out, cap - 160, p, info[i].client_id, 48);
        p += (size_t)snprintf(out + p, cap - p,
                              "\",\"phase\":\"%s\",\"phase_n\":%d,\"score\":%d,\"quarantined\":%s}",
                              fsm_phase_name(info[i].phase), (int)info[i].phase, info[i].threat_score,
                              info[i].quarantined ? "true" : "false");
        if (p + 8 >= cap) { p = before; break; }
    }
    snprintf(out + p, cap - p, "]}");
}

/* In-place percent-decoding of a query value; false on bad escapes or control bytes. */
static bool url_decode(char *s)
{
    char *w = s;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '%') {
            int h = -1, l = -1;
            char a = s[1], b = a ? s[2] : 0;
            h = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
            l = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
            if (h < 0 || l < 0) return false;
            c = (unsigned char)(h * 16 + l);
            s += 2;
        }
        if (c < 0x20 || c == 0x7f) return false;
        *w++ = (char)c;
    }
    *w = '\0';
    return true;
}

static void conn_close(Conn *c)
{
    if (c->fd >= 0) close(c->fd);
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

/* Returns true if the connection was promoted to an SSE stream (kept open). */
static bool handle_request(Telemetry *t, Conn *c)
{
    char method[8], path[256], hv[160];
    char *sp1, *sp2;
    size_t ml, pl;

    sp1 = strchr(c->req, ' ');
    sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
    if (!sp1 || !sp2) { reply_text(c->fd, 400, "Bad Request", "bad request\n"); return false; }
    ml = (size_t)(sp1 - c->req);
    pl = (size_t)(sp2 - sp1 - 1);
    if (ml >= sizeof(method) || pl == 0 || pl >= sizeof(path)) {
        reply_text(c->fd, 400, "Bad Request", "bad request\n");
        return false;
    }
    memcpy(method, c->req, ml); method[ml] = '\0';
    memcpy(path, sp1 + 1, pl);  path[pl] = '\0';

    if (!header(c->req, "Host", hv, sizeof(hv)) || !host_ok(hv)) {
        reply_text(c->fd, 403, "Forbidden", "forbidden host\n");
        return false;
    }

    if (!request_authed(t, c->req)) {
        /* Login link: /?token=<token> -> cookie + redirect (the token leaves the address bar). */
        if (strcmp(method, "GET") == 0 && strncmp(path, "/?token=", 8) == 0 && ct_eq(path + 8, t->token)) {
            char h[400];
            int n = snprintf(h, sizeof(h),
                             "HTTP/1.1 302 Found\r\nLocation: /\r\n"
                             "Set-Cookie: cage_ui=%s; Path=/; HttpOnly; SameSite=Strict\r\n"
                             "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n"
                             "Content-Length: 0\r\nConnection: close\r\n\r\n", t->token);
            (void)send_all(c->fd, h, (size_t)n);
            return false;
        }
        reply_text(c->fd, 401, "Unauthorized",
                   "authentication required: open the dashboard link printed by the_cage at startup\n");
        return false;
    }

    if (strcmp(method, "GET") == 0) {
        if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)
            serve_file(t, c->fd, "index.html", "text/html; charset=utf-8");
        else if (strcmp(path, "/style.css") == 0)
            serve_file(t, c->fd, "style.css", "text/css; charset=utf-8");
        else if (strcmp(path, "/app.js") == 0)
            serve_file(t, c->fd, "app.js", "text/javascript; charset=utf-8");
        else if (strcmp(path, "/api/sessions") == 0) {
            char js[8192];
            sessions_json(t->srv, js, sizeof(js));
            reply(c->fd, 200, "OK", "application/json", js, strlen(js));
        } else if (strcmp(path, "/api/stats") == 0) {
            char js[1024];
            stats_json(t->srv, js, sizeof(js));
            reply(c->fd, 200, "OK", "application/json", js, strlen(js));
        } else if (strcmp(path, "/events") == 0) {
            static const char hdr[] =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n"
                "X-Accel-Buffering: no\r\nConnection: keep-alive\r\n\r\n";
            char hello[160];
            uint64_t from, i;
            int n = snprintf(hello, sizeof(hello), "event: hello\ndata: {\"hold_ms\":%d,\"now\":%llu}\n\n",
                             t->hold_ms, (unsigned long long)(now_ms() - t->t0_ms));
            if (!send_all(c->fd, hdr, sizeof(hdr) - 1) || !send_all(c->fd, hello, (size_t)n))
                return false;
            pthread_mutex_lock(&t->lock);                       /* replay recent history */
            from = t->next_seq > TEL_REPLAY + 1 ? t->next_seq - TEL_REPLAY : 1;
            for (i = from; i < t->next_seq; i++) {
                const TelEvent *e = &t->ring[i % TEL_RING];
                char line[TEL_JSON_MAX + 64];
                int w = snprintf(line, sizeof(line), "id: %llu\ndata: %s\n\n",
                                 (unsigned long long)e->seq, e->json);
                if (w > 0) (void)send(c->fd, line, (size_t)w, MSG_NOSIGNAL | MSG_DONTWAIT);
            }
            c->last_seq = t->next_seq - 1;
            pthread_mutex_unlock(&t->lock);
            c->st = C_SSE;
            return true;
        } else
            reply_text(c->fd, 404, "Not Found", "not found\n");
        return false;
    }

    if (strcmp(method, "POST") == 0 && strncmp(path, "/api/cancel/", 12) == 0) {
        char *end;
        unsigned long long id;
        char xv[8];
        if (!header(c->req, "X-Cage", xv, sizeof(xv)) || strcmp(xv, "1") != 0) {
            reply_text(c->fd, 403, "Forbidden", "missing X-Cage header\n");
            return false;
        }
        id = strtoull(path + 12, &end, 10);
        if (end == path + 12 || *end != '\0') { reply_text(c->fd, 400, "Bad Request", "bad id\n"); return false; }
        if (server_cancel(t->srv, id)) reply(c->fd, 200, "OK", "application/json", "{\"ok\":true}", 11);
        else                           reply(c->fd, 404, "Not Found", "application/json", "{\"ok\":false}", 12);
        return false;
    }

    /* Human-in-the-loop unban: POST /api/unban?client=<percent-encoded session id>
     * (alias /api/session/release). Same CSRF guard as cancel. */
    if (strcmp(method, "POST") == 0 &&
        (strncmp(path, "/api/unban?client=", 18) == 0 || strncmp(path, "/api/session/release?client=", 28) == 0)) {
        char xv[8], id[96];
        const char *q = strchr(path, '=') + 1;
        if (!header(c->req, "X-Cage", xv, sizeof(xv)) || strcmp(xv, "1") != 0) {
            reply_text(c->fd, 403, "Forbidden", "missing X-Cage header\n");
            return false;
        }
        if (strlen(q) == 0 || strlen(q) >= sizeof(id)) { reply_text(c->fd, 400, "Bad Request", "bad client\n"); return false; }
        memcpy(id, q, strlen(q) + 1);
        if (!url_decode(id) || id[0] == '\0' || strlen(id) >= sizeof(((SessionBucket *)0)->client_id)) {
            reply_text(c->fd, 400, "Bad Request", "bad client\n");
            return false;
        }
        if (session_release_quarantine(server_ledger(t->srv), id))
            reply(c->fd, 200, "OK", "application/json", "{\"ok\":true}", 11);
        else
            reply(c->fd, 404, "Not Found", "application/json", "{\"ok\":false}", 12);
        return false;
    }

    reply_text(c->fd, 405, "Method Not Allowed", "method not allowed\n");
    return false;
}

/* ---------------------------------------------------------------- thread */

static void push_events(Telemetry *t)
{
    int i;
    for (i = 0; i < TEL_MAX_CONN; i++) {
        Conn *c = &t->conns[i];
        uint64_t s;
        if (c->st != C_SSE) continue;
        pthread_mutex_lock(&t->lock);
        s = c->last_seq + 1;
        if (t->next_seq > TEL_RING && s < t->next_seq - TEL_RING + 1)
            s = t->next_seq - TEL_RING + 1;                      /* fell behind: skip the overwritten */
        for (; s < t->next_seq; s++) {
            const TelEvent *e = &t->ring[s % TEL_RING];
            char line[TEL_JSON_MAX + 64];
            int w = snprintf(line, sizeof(line), "id: %llu\ndata: %s\n\n", (unsigned long long)e->seq, e->json);
            ssize_t r = w > 0 ? send(c->fd, line, (size_t)w, MSG_NOSIGNAL | MSG_DONTWAIT) : -1;
            if (r != (ssize_t)w) { conn_close(c); break; }       /* slow or gone: drop the viewer */
            c->last_seq = s;
        }
        pthread_mutex_unlock(&t->lock);
    }
}

static void push_stats(Telemetry *t)
{
    char js[1024], line[1100];
    int i, w;
    stats_json(t->srv, js, sizeof(js));
    w = snprintf(line, sizeof(line), "event: stats\ndata: %s\n\n", js);
    for (i = 0; i < TEL_MAX_CONN; i++) {
        Conn *c = &t->conns[i];
        if (c->st == C_SSE && send(c->fd, line, (size_t)w, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)w)
            conn_close(c);
    }
}

static void push_sessions(Telemetry *t)
{
    char js[8192], line[8300];
    int i, w;
    bool any = false;
    for (i = 0; i < TEL_MAX_CONN; i++)
        if (t->conns[i].st == C_SSE) any = true;
    if (!any) return;
    sessions_json(t->srv, js, sizeof(js));
    w = snprintf(line, sizeof(line), "event: sessions\ndata: %s\n\n", js);
    if (w <= 0 || (size_t)w >= sizeof(line)) return;
    for (i = 0; i < TEL_MAX_CONN; i++) {
        Conn *c = &t->conns[i];
        if (c->st == C_SSE && send(c->fd, line, (size_t)w, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)w)
            conn_close(c);
    }
}

static bool should_stop(Telemetry *t)
{
    bool v;
    pthread_mutex_lock(&t->lock);
    v = t->stop_flag != 0;
    pthread_mutex_unlock(&t->lock);
    return v;
}

static void *tel_thread(void *arg)
{
    Telemetry *t = arg;
    uint64_t last_stats = 0;
    while (!should_stop(t)) {
        struct pollfd pf[2 + TEL_MAX_CONN];
        int map[TEL_MAX_CONN], n = 0, i;
        uint64_t now;

        pf[n].fd = t->lfd;     pf[n].events = POLLIN; pf[n].revents = 0; n++;
        pf[n].fd = t->wake[0]; pf[n].events = POLLIN; pf[n].revents = 0; n++;
        for (i = 0; i < TEL_MAX_CONN; i++) {
            map[i] = -1;
            if (t->conns[i].st != C_FREE) {
                pf[n].fd = t->conns[i].fd; pf[n].events = POLLIN; pf[n].revents = 0;
                map[i] = n++;
            }
        }
        if (poll(pf, (nfds_t)n, 250) < 0 && errno != EINTR) break;
        if (should_stop(t)) break;
        now = now_ms();

        if (pf[1].revents & POLLIN) {
            char junk[64];
            while (read(t->wake[0], junk, sizeof(junk)) > 0) {}
        }

        if (pf[0].revents & POLLIN) {
            int fd = accept(t->lfd, NULL, NULL);
            if (fd >= 0) {
                int slot = -1;
                for (i = 0; i < TEL_MAX_CONN; i++)
                    if (t->conns[i].st == C_FREE) { slot = i; break; }
                if (slot < 0) close(fd);
                else {
                    Conn *c = &t->conns[slot];
                    memset(c, 0, sizeof(*c));
                    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
                    c->fd = fd; c->st = C_READING; c->deadline_ms = now + TEL_REQ_MS;
                }
            }
        }

        for (i = 0; i < TEL_MAX_CONN; i++) {
            Conn *c = &t->conns[i];
            if (c->st == C_FREE || map[i] < 0) continue;
            if (c->st == C_SSE) {
                if (pf[map[i]].revents & (POLLIN | POLLHUP | POLLERR)) {   /* viewers never send; EOF = gone */
                    char junk[256];
                    ssize_t r = recv(c->fd, junk, sizeof(junk), MSG_DONTWAIT);
                    if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                        conn_close(c);
                }
                continue;
            }
            if (pf[map[i]].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t r = recv(c->fd, c->req + c->len, (size_t)(TEL_REQ_MAX - 1 - c->len), 0);
                if (r > 0) {
                    c->len += (int)r;
                    c->req[c->len] = '\0';
                    if (strstr(c->req, "\r\n\r\n")) {
                        if (!handle_request(t, c)) conn_close(c);
                        continue;
                    }
                    if (c->len >= TEL_REQ_MAX - 1) {
                        reply_text(c->fd, 431, "Request Header Fields Too Large", "too large\n");
                        conn_close(c);
                        continue;
                    }
                } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    conn_close(c);
                    continue;
                }
            }
            if (c->st == C_READING && now > c->deadline_ms)
                conn_close(c);                                    /* slow-loris guard */
        }

        push_events(t);
        if (now - last_stats >= 1000) {
            last_stats = now;
            push_stats(t);
            push_sessions(t);
        }
    }
    for (int i = 0; i < TEL_MAX_CONN; i++)
        if (t->conns[i].st != C_FREE) conn_close(&t->conns[i]);
    return NULL;
}

/* ------------------------------------------------------------- lifecycle */

Telemetry *telemetry_create(uint16_t port, const char *ui_dir, int hold_ms, CageServer *srv,
                            const char *token)
{
    Telemetry *t;
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    int one = 1, i;
    char probe[640];
    FILE *f;

    if (!srv || !ui_dir || strlen(ui_dir) >= sizeof(t->ui_dir) - 1) return NULL;
    if (token && !server_auth_token_valid(token)) return NULL;
    snprintf(probe, sizeof(probe), "%s/index.html", ui_dir);
    f = fopen(probe, "rb");
    if (!f) { LOG_ERROR("dashboard files not found in '%s' (use --ui-dir)", ui_dir); return NULL; }
    fclose(f);

    t = calloc(1, sizeof(*t));
    if (!t) return NULL;
    t->hold_ms = hold_ms;
    t->srv = srv;
    t->next_seq = 1;
    t->t0_ms = now_ms();
    strcpy(t->ui_dir, ui_dir);
    if (token) strcpy(t->token, token);
    for (i = 0; i < TEL_MAX_CONN; i++) t->conns[i].fd = -1;
    pthread_mutex_init(&t->lock, NULL);

    if (pipe(t->wake) != 0) { free(t); return NULL; }
    fcntl(t->wake[0], F_SETFL, O_NONBLOCK);
    fcntl(t->wake[1], F_SETFL, O_NONBLOCK);
    fcntl(t->wake[0], F_SETFD, FD_CLOEXEC);
    fcntl(t->wake[1], F_SETFD, FD_CLOEXEC);

    t->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (t->lfd < 0) goto fail;
    setsockopt(t->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    fcntl(t->lfd, F_SETFD, FD_CLOEXEC);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);                   /* never anything but loopback */
    a.sin_port = htons(port);
    if (bind(t->lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(t->lfd, 16) != 0) {
        close(t->lfd);
        goto fail;
    }
    fcntl(t->lfd, F_SETFL, O_NONBLOCK);
    getsockname(t->lfd, (struct sockaddr *)&a, &al);
    t->port = ntohs(a.sin_port);
    return t;
fail:
    close(t->wake[0]); close(t->wake[1]);
    pthread_mutex_destroy(&t->lock);
    free(t);
    return NULL;
}

uint16_t telemetry_port(const Telemetry *t) { return t ? t->port : 0; }

bool telemetry_start(Telemetry *t)
{
    if (!t || t->running) return false;
    if (pthread_create(&t->th, NULL, tel_thread, t) != 0) return false;
    t->running = true;
    return true;
}

void telemetry_stop(Telemetry *t)
{
    if (!t || !t->running) return;
    pthread_mutex_lock(&t->lock);
    t->stop_flag = 1;
    pthread_mutex_unlock(&t->lock);
    if (write(t->wake[1], "x", 1) < 0) { /* ignore */ }
    pthread_join(t->th, NULL);
    t->running = false;
}

void telemetry_destroy(Telemetry *t)
{
    if (!t) return;
    telemetry_stop(t);
    close(t->lfd);
    close(t->wake[0]);
    close(t->wake[1]);
    pthread_mutex_destroy(&t->lock);
    free(t);
}
