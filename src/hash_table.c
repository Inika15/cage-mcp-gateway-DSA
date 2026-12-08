#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "hash_table.h"
#include "common.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

SessionLedger *session_ledger_init(void)
{
    SessionLedger *l = calloc(1, sizeof(*l));
    if (!l)
        return NULL;
    pthread_mutex_init(&l->lock, NULL);
    return l;
}

uint32_t hash_djb2(const unsigned char *str)
{
    uint32_t hash = 5381;
    int c;
    while ((c = *str++))
        hash = ((hash << 5) + hash) + (uint32_t)c; /* hash * 33 + c */
    return hash;
}

static time_t monotonic_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

time_t session_now(void)
{
    return monotonic_seconds();
}

/* Caller holds ledger->lock. Returns NULL if not found. */
static SessionBucket *find_bucket(SessionLedger *l, const char *client_id)
{
    uint32_t idx = hash_djb2((const unsigned char *)client_id) % HASH_TABLE_BUCKETS;
    for (SessionBucket *b = l->buckets[idx]; b; b = b->next) {
        if (strncmp(b->client_id, client_id, sizeof(b->client_id) - 1) == 0)
            return b;
    }
    return NULL;
}

/* Caller holds ledger->lock. Returns NULL on OOM. */
static SessionBucket *find_or_create_bucket(SessionLedger *l, const char *client_id)
{
    SessionBucket *b = find_bucket(l, client_id);
    if (b)
        return b;

    b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    strncpy(b->client_id, client_id, sizeof(b->client_id) - 1);
    b->window_start = monotonic_seconds();

    uint32_t idx = hash_djb2((const unsigned char *)client_id) % HASH_TABLE_BUCKETS;
    b->next = l->buckets[idx];
    l->buckets[idx] = b;
    l->total_sessions++;
    return b;
}

bool session_check_rate_limit(SessionLedger *ledger, const char *client_id)
{
    if (!ledger || !client_id)
        return false;

    pthread_mutex_lock(&ledger->lock);

    SessionBucket *b = find_or_create_bucket(ledger, client_id);
    if (!b || b->is_quarantined) {
        pthread_mutex_unlock(&ledger->lock);
        return false; /* fail closed */
    }

    time_t now = monotonic_seconds();
    if (now - b->window_start >= RATE_LIMIT_WINDOW_SEC) {
        b->window_start = now;
        b->request_count = 0;
    }

    bool allowed = true;
    if (b->request_count >= MAX_REQUESTS_PER_WINDOW)
        allowed = false;
    else
        b->request_count++;

    pthread_mutex_unlock(&ledger->lock);
    return allowed;
}

void session_record_threat(SessionLedger *ledger, const char *client_id, int score)
{
    if (!ledger || !client_id || score <= 0)
        return;

    pthread_mutex_lock(&ledger->lock);
    SessionBucket *b = find_or_create_bucket(ledger, client_id);
    if (b) {
        if (b->cumulative_threat_score > INT_MAX - score)
            b->cumulative_threat_score = INT_MAX; /* saturate */
        else
            b->cumulative_threat_score += score;

        if (b->cumulative_threat_score >= THREAT_QUARANTINE_THRESHOLD)
            b->is_quarantined = true;
    }
    pthread_mutex_unlock(&ledger->lock);
}

bool session_is_quarantined(SessionLedger *ledger, const char *client_id)
{
    if (!ledger || !client_id)
        return false;
    pthread_mutex_lock(&ledger->lock);
    SessionBucket *b = find_bucket(ledger, client_id);
    bool q = b ? b->is_quarantined : false;
    pthread_mutex_unlock(&ledger->lock);
    return q;
}

int session_get_threat_score(SessionLedger *ledger, const char *client_id)
{
    if (!ledger || !client_id)
        return 0;
    pthread_mutex_lock(&ledger->lock);
    SessionBucket *b = find_bucket(ledger, client_id);
    int s = b ? b->cumulative_threat_score : 0;
    pthread_mutex_unlock(&ledger->lock);
    return s;
}

bool session_release_quarantine(SessionLedger *ledger, const char *client_id)
{
    bool found;
    if (!ledger || !client_id)
        return false;
    pthread_mutex_lock(&ledger->lock);
    SessionBucket *b = find_bucket(ledger, client_id);
    found = b != NULL;
    if (b) {
        b->is_quarantined = false;
        b->cumulative_threat_score = 0;
        b->phase = FSM_PHASE_IDLE;
        b->last_phase_ts = 0;
        b->phase_mask = 0;
        b->art_n = 0;
        b->art_next = 0;
    }
    pthread_mutex_unlock(&ledger->lock);
    return found;
}

bool session_fsm_observe(SessionLedger *ledger, const char *client_id, AttackPhase observed,
                         time_t now, FsmStep *out)
{
    SessionBucket *b;
    FsmState st;
    FsmStep r;

    if (!ledger || !client_id)
        return false;
    pthread_mutex_lock(&ledger->lock);
    b = find_or_create_bucket(ledger, client_id);
    if (!b) {
        pthread_mutex_unlock(&ledger->lock);
        return false;
    }
    st.phase = b->phase;
    st.last_phase_ts = b->last_phase_ts;
    st.phase_mask = b->phase_mask;
    r = fsm_step(&st, observed, now);
    b->phase = st.phase;
    b->last_phase_ts = st.last_phase_ts;
    b->phase_mask = st.phase_mask;
    pthread_mutex_unlock(&ledger->lock);
    if (out)
        *out = r;
    return true;
}

bool session_fsm_event(SessionLedger *ledger, const char *client_id, const FsmEvent *ev,
                       bool provenance, time_t now, FsmStep *out)
{
    SessionBucket *b;
    FsmState st;
    FsmStep r;
    uint8_t pre_mask;
    FsmOrigin origin = FSM_ORIGIN_NONE;

    if (!ledger || !client_id || !ev)
        return false;
    pthread_mutex_lock(&ledger->lock);
    b = find_or_create_bucket(ledger, client_id);
    if (!b) {
        pthread_mutex_unlock(&ledger->lock);
        return false;
    }
    if (provenance && ev->op == FSM_OP_DEFINE && ev->name[0]) {
        unsigned k, slot = FSM_MAX_ARTIFACTS;
        for (k = 0; k < b->art_n; k++)
            if (strcmp(b->art[k].name, ev->name) == 0)
                slot = k;
        if (slot == FSM_MAX_ARTIFACTS) {
            if (b->art_n < FSM_MAX_ARTIFACTS)
                slot = b->art_n++;
            else {
                slot = b->art_next;
                b->art_next = (uint8_t)((b->art_next + 1) % FSM_MAX_ARTIFACTS);
            }
        }
        memcpy(b->art[slot].name, ev->name, sizeof(b->art[slot].name));
        b->art[slot].origin = (uint8_t)ev->origin;
    } else if (provenance && ev->op == FSM_OP_RUN && ev->name[0]) {
        unsigned k;
        for (k = 0; k < b->art_n; k++)
            if (strcmp(b->art[k].name, ev->name) == 0)
                origin = (FsmOrigin)b->art[k].origin;
    }
    st.phase = b->phase;
    st.last_phase_ts = b->last_phase_ts;
    st.phase_mask = b->phase_mask;
    pre_mask = fsm_effective_phase(&st, now) == FSM_PHASE_IDLE ? 0 : st.phase_mask;
    r = fsm_step(&st, ev->phase, now);
    r.linked = origin;
    if (origin == FSM_ORIGIN_LOCAL && ev->phase == FSM_PHASE_EXEC_EXFIL &&
        !(pre_mask & ((1u << FSM_PHASE_RECON) | (1u << FSM_PHASE_DISCOVERY))) &&
        r.bonus > FSM_LOCAL_BUILD_BONUS) {
        r.bonus = FSM_LOCAL_BUILD_BONUS;
        r.demoted = 1;
    }
    b->phase = st.phase;
    b->last_phase_ts = st.last_phase_ts;
    b->phase_mask = st.phase_mask;
    pthread_mutex_unlock(&ledger->lock);
    if (out)
        *out = r;
    return true;
}

size_t session_snapshot(SessionLedger *ledger, SessionInfo *out, size_t max, time_t now)
{
    size_t n = 0;
    int i;
    if (!ledger || !out)
        return 0;
    pthread_mutex_lock(&ledger->lock);
    for (i = 0; i < HASH_TABLE_BUCKETS && n < max; i++) {
        SessionBucket *b;
        for (b = ledger->buckets[i]; b && n < max; b = b->next) {
            FsmState st;
            AttackPhase ph;
            st.phase = b->phase;
            st.last_phase_ts = b->last_phase_ts;
            st.phase_mask = b->phase_mask;
            ph = fsm_effective_phase(&st, now);
            if (ph == FSM_PHASE_IDLE && b->cumulative_threat_score == 0 && !b->is_quarantined)
                continue;
            memcpy(out[n].client_id, b->client_id, sizeof(out[n].client_id));
            out[n].phase = ph;
            out[n].threat_score = b->cumulative_threat_score;
            out[n].quarantined = b->is_quarantined;
            out[n].requests = b->request_count;
            n++;
        }
    }
    pthread_mutex_unlock(&ledger->lock);
    return n;
}

void session_ledger_destroy(SessionLedger *ledger)
{
    if (!ledger)
        return;
    for (int i = 0; i < HASH_TABLE_BUCKETS; i++) {
        SessionBucket *b = ledger->buckets[i];
        while (b) {
            SessionBucket *next = b->next;
            free(b);
            b = next;
        }
    }
    pthread_mutex_destroy(&ledger->lock);
    free(ledger);
}
