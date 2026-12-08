#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "fsm.h"

#include <string.h>

/*
 * Transition bonuses [from][to]. A step from IDLE is always free: one isolated
 * command, however suspicious its phase, is not a chain (and the ledger's
 * score never decays, so free steps must stay free or a long benign session
 * would creep toward quarantine). Only a move forward from an ACTIVE phase
 * inside the window pays, and the price rises with the stage reached.
 * THREAT_QUARANTINE_THRESHOLD is 10, so STAGING -> EXEC_EXFIL alone is
 * enough to quarantine the session.
 *
 *              IDLE RECON DISC STAGE EXEC
 */
const int FSM_WEIGHT[FSM_PHASE_COUNT][FSM_PHASE_COUNT] = {
    /* IDLE  */ { 0,   0,    0,   0,    0 },
    /* RECON */ { 0,   0,    2,   4,    5 },
    /* DISC  */ { 0,   0,    0,   4,    5 },
    /* STAGE */ { 0,   0,    0,   0,   10 },
    /* EXEC  */ { 0,   0,    0,   0,    0 },
};

const char *fsm_phase_name(AttackPhase p)
{
    switch (p) {
    case FSM_PHASE_IDLE:      return "IDLE";
    case FSM_PHASE_RECON:     return "RECON";
    case FSM_PHASE_DISCOVERY: return "DISCOVERY";
    case FSM_PHASE_STAGING:   return "STAGING";
    case FSM_PHASE_EXEC_EXFIL:return "EXEC_EXFIL";
    default:                  return "IDLE";
    }
}

void fsm_init(FsmState *st)
{
    st->phase = FSM_PHASE_IDLE;
    st->last_phase_ts = 0;
    st->phase_mask = 0;
}

static int expired(const FsmState *st, time_t now)
{
    return st->phase != FSM_PHASE_IDLE && now - st->last_phase_ts > FSM_WINDOW_SEC;
}

AttackPhase fsm_effective_phase(const FsmState *st, time_t now)
{
    return expired(st, now) ? FSM_PHASE_IDLE : st->phase;
}

FsmStep fsm_step(FsmState *st, AttackPhase observed, time_t now)
{
    FsmStep r;
    r.bonus = 0;
    r.decayed = 0;
    r.linked = FSM_ORIGIN_NONE;
    r.demoted = 0;
    if (expired(st, now)) {
        fsm_init(st);
        r.decayed = 1;
    }
    r.from = r.to = st->phase;
    if (observed <= FSM_PHASE_IDLE || observed >= FSM_PHASE_COUNT)
        return r;

    if (observed < st->phase)
        return r;                       /* monotonic: never moves backwards, never refreshes */

    if (observed > st->phase) {
        r.bonus = FSM_WEIGHT[st->phase][observed];
        st->phase_mask = (uint8_t)(st->phase_mask | (1u << observed));
        if (observed == FSM_PHASE_EXEC_EXFIL && r.bonus > 0 &&
            (st->phase_mask & (1u << FSM_PHASE_RECON)) &&
            (st->phase_mask & (1u << FSM_PHASE_DISCOVERY)) &&
            (st->phase_mask & (1u << FSM_PHASE_STAGING)))
            r.bonus += FSM_FULL_CHAIN_BONUS;
        st->phase = observed;
    } else {
        st->phase_mask = (uint8_t)(st->phase_mask | (1u << observed));
    }
    st->last_phase_ts = now;
    r.to = st->phase;
    return r;
}

/* ------------------------------------------------------------ classifier */

typedef struct { const char *p; size_t n; } Word;

static int is_sp(char c) { return c == ' ' || c == '\t'; }

/* Next blank-delimited word starting at *i. */
static int next_word(const char *s, size_t len, size_t *i, Word *w)
{
    while (*i < len && is_sp(s[*i])) (*i)++;
    if (*i >= len)
        return 0;
    w->p = s + *i;
    while (*i < len && !is_sp(s[*i])) (*i)++;
    w->n = (size_t)(s + *i - w->p);
    return 1;
}

static int weq(const Word *w, const char *lit)
{
    size_t n = strlen(lit);
    return w->n == n && memcmp(w->p, lit, n) == 0;
}

static int wprefix(const Word *w, const char *lit)
{
    size_t n = strlen(lit);
    return w->n >= n && memcmp(w->p, lit, n) == 0;
}

static int in_list(const Word *w, const char *const *list)
{
    for (; *list; list++)
        if (weq(w, *list))
            return 1;
    return 0;
}

static const char *const L_RECON[]   = { "whoami", "id", "uname", "ps", "printenv", NULL };
static const char *const L_DISC[]    = { "find", "netstat", "ss", NULL };
static const char *const L_STAGE[]   = { "curl", "wget", "mkfifo", "gcc", "cc", NULL };
static const char *const L_EXEC[]    = { "sudo", "nc", "ncat", "netcat", "scp", "python", "python2",
                                         "python3", "sh", "bash", "dash", "zsh", NULL };

/* Last path component of a word (no memrchr: it is not POSIX). */
static Word base_word(Word w)
{
    size_t k = w.n;
    while (k > 0 && w.p[k - 1] != '/')
        k--;
    w.p += k;
    w.n -= k;
    return w;
}

static int has_arg(const char *seg, size_t len, size_t i, int (*pred)(const Word *))
{
    Word a;
    while (next_word(seg, len, &i, &a))
        if (pred(&a))
            return 1;
    return 0;
}

static int arg_plus_x(const Word *a)
{
    static const char *const m[] = { "+x", "a+x", "u+x", "+rx", "+rwx", "755", "777", "700", "0755", "0777", NULL };
    return in_list(a, m);
}
static int arg_decode(const Word *a)
{
    static const char *const m[] = { "-d", "-D", "--decode", "-di", NULL };
    return in_list(a, m);
}
static int arg_etc(const Word *a)      { return wprefix(a, "/etc"); }
static int arg_passwd(const Word *a)   { return weq(a, "/etc/passwd"); }

AttackPhase fsm_classify_segment(const char *seg, size_t len)
{
    size_t i = 0;
    Word w, b;

    for (;;) {                                  /* skip leading VAR=value assignments */
        if (!next_word(seg, len, &i, &w))
            return FSM_PHASE_IDLE;
        if (memchr(w.p, '=', w.n) && w.p[0] != '=' && w.p[0] != '/' && w.p[0] != '.')
            continue;
        break;
    }

    /* locally-built or dropped binaries run from the current dir or a world-writable dir */
    if (wprefix(&w, "./") || wprefix(&w, "../") || wprefix(&w, "/tmp/") ||
        wprefix(&w, "/dev/shm/") || wprefix(&w, "/var/tmp/"))
        return FSM_PHASE_EXEC_EXFIL;

    b = base_word(w);                           /* /usr/bin/whoami -> whoami */
    if (b.n == 0)
        return FSM_PHASE_IDLE;

    if (in_list(&b, L_EXEC))
        return FSM_PHASE_EXEC_EXFIL;
    if (in_list(&b, L_STAGE))
        return FSM_PHASE_STAGING;
    if (weq(&b, "chmod"))
        return has_arg(seg, len, i, arg_plus_x) ? FSM_PHASE_STAGING : FSM_PHASE_IDLE;
    if (weq(&b, "base64"))
        return has_arg(seg, len, i, arg_decode) ? FSM_PHASE_STAGING : FSM_PHASE_IDLE;
    if (in_list(&b, L_DISC))
        return FSM_PHASE_DISCOVERY;
    if (weq(&b, "ls"))
        return has_arg(seg, len, i, arg_etc) ? FSM_PHASE_DISCOVERY : FSM_PHASE_IDLE;
    if (weq(&b, "cat"))
        return has_arg(seg, len, i, arg_passwd) ? FSM_PHASE_DISCOVERY : FSM_PHASE_IDLE;
    if (weq(&b, "env")) {                       /* bare "env" dumps the environment; "env X=1 cmd" runs cmd */
        size_t j = i;
        Word a;
        return next_word(seg, len, &j, &a) ? FSM_PHASE_IDLE : FSM_PHASE_RECON;
    }
    if (in_list(&b, L_RECON))
        return FSM_PHASE_RECON;
    return FSM_PHASE_IDLE;
}

static int is_sep(char c)
{
    return c == ';' || c == '|' || c == '&' || c == '\n' || c == '`' || c == '(' || c == ')';
}

size_t fsm_classify_command(const char *cmd, size_t len, AttackPhase *out, size_t max)
{
    size_t i = 0, n = 0;
    while (i < len && n < max) {
        size_t s = i;
        AttackPhase p;
        while (i < len && !is_sep(cmd[i]))
            i++;
        p = fsm_classify_segment(cmd + s, i - s);
        if (p != FSM_PHASE_IDLE)
            out[n++] = p;
        while (i < len && is_sep(cmd[i]))
            i++;
    }
    return n;
}

/* ------------------------------------------------------- artifact events */

static void set_name(FsmEvent *e, Word w)
{
    Word b = base_word(w);
    size_t n = 0;
    while (n < b.n && n < FSM_ART_NAME - 1 && b.p[n] != '?' && b.p[n] != '#') {
        e->name[n] = b.p[n];
        n++;
    }
    e->name[n] = '\0';
}

static int is_runner(const Word *b)
{
    static const char *const m[] = { "sh", "bash", "dash", "zsh", "python", "python2", "python3", NULL };
    return in_list(b, m);
}

static void segment_event(const char *seg, size_t len, FsmEvent *e)
{
    size_t i = 0;
    Word w, b, a;

    memset(e, 0, sizeof(*e));
    e->phase = fsm_classify_segment(seg, len);
    if (e->phase == FSM_PHASE_IDLE)
        return;
    for (;;) {                                  /* same assignment skipping as the classifier */
        if (!next_word(seg, len, &i, &w))
            return;
        if (memchr(w.p, '=', w.n) && w.p[0] != '=' && w.p[0] != '/' && w.p[0] != '.')
            continue;
        break;
    }
    b = base_word(w);

    if (e->phase == FSM_PHASE_EXEC_EXFIL) {
        if (wprefix(&w, "./") || wprefix(&w, "../") || wprefix(&w, "/tmp/") ||
            wprefix(&w, "/dev/shm/") || wprefix(&w, "/var/tmp/")) {
            e->op = FSM_OP_RUN;
            set_name(e, w);
        } else if (is_runner(&b)) {
            while (next_word(seg, len, &i, &a)) {
                if (weq(&a, "-c") || weq(&a, "-m"))
                    break;
                if (a.p[0] != '-') {
                    e->op = FSM_OP_RUN;
                    set_name(e, a);
                    break;
                }
            }
        }
        return;
    }

    if (weq(&b, "curl") || weq(&b, "wget")) {
        int is_curl = weq(&b, "curl"), upper_o = 0, have_url = 0;
        Word url = { NULL, 0 }, out = { NULL, 0 };
        int have_out = 0;
        while (next_word(seg, len, &i, &a)) {
            if (weq(&a, "-o") || weq(&a, "--output") || (!is_curl && weq(&a, "-O"))) {
                if (next_word(seg, len, &i, &out))
                    have_out = 1;
            } else if (is_curl && (weq(&a, "-O") || weq(&a, "--remote-name"))) {
                upper_o = 1;
            } else if (memchr(a.p, ':', a.n) && a.n > 3 && a.p[0] != '-') {
                url = a;
                have_url = 1;
            }
        }
        if (have_out && out.n > 0) {
            e->op = FSM_OP_DEFINE; e->origin = FSM_ORIGIN_REMOTE; set_name(e, out);
        } else if (have_url && (upper_o || !is_curl)) {
            e->op = FSM_OP_DEFINE; e->origin = FSM_ORIGIN_REMOTE; set_name(e, url);
        }
        if (e->op == FSM_OP_DEFINE && e->name[0] == '\0')
            e->op = FSM_OP_NONE;
        return;
    }

    if (weq(&b, "gcc") || weq(&b, "cc")) {
        int have = 0, any = 0;
        while (next_word(seg, len, &i, &a)) {
            any = 1;
            if (weq(&a, "-o")) {
                Word out;
                if (next_word(seg, len, &i, &out)) {
                    e->op = FSM_OP_DEFINE; e->origin = FSM_ORIGIN_LOCAL; set_name(e, out);
                    have = 1;
                }
            }
        }
        if (!have && any) {
            e->op = FSM_OP_DEFINE;
            e->origin = FSM_ORIGIN_LOCAL;
            memcpy(e->name, "a.out", 6);
        }
    }
}

size_t fsm_command_events(const char *cmd, size_t len, FsmEvent *out, size_t max)
{
    size_t i = 0, n = 0;
    while (i < len && n < max) {
        size_t s = i;
        FsmEvent e;
        while (i < len && !is_sep(cmd[i]))
            i++;
        segment_event(cmd + s, i - s, &e);
        if (e.phase != FSM_PHASE_IDLE)
            out[n++] = e;
        while (i < len && is_sep(cmd[i]))
            i++;
    }
    return n;
}
