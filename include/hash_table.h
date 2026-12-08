#ifndef HASH_TABLE_H
#define HASH_TABLE_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <stddef.h>

#include "fsm.h"

#define HASH_TABLE_BUCKETS 4096
#define RATE_LIMIT_WINDOW_SEC 1
#define MAX_REQUESTS_PER_WINDOW 15

typedef struct SessionBucket {
    char client_id[64];
    uint32_t request_count;
    time_t window_start;          /* CLOCK_MONOTONIC seconds */
    int cumulative_threat_score;
    bool is_quarantined;
    AttackPhase phase;            /* kill-chain FSM state (Phase 7); all three are */
    time_t last_phase_ts;         /* protected by the ledger lock, like the rest   */
    uint8_t phase_mask;
    FsmArtifact art[FSM_MAX_ARTIFACTS]; /* artifacts this session fetched or compiled */
    uint8_t art_n, art_next;
    struct SessionBucket *next;   /* Separate Chaining */
} SessionBucket;

typedef struct {
    SessionBucket *buckets[HASH_TABLE_BUCKETS];
    uint32_t total_sessions;
    pthread_mutex_t lock;         /* receiver + inspector threads share the ledger */
} SessionLedger;

SessionLedger *session_ledger_init(void);

/* Classic DJB2: hash = hash * 33 + c, seed 5381. */
uint32_t hash_djb2(const unsigned char *str);

/*
 * Fixed-window rate limiter. Returns true if the request is ALLOWED,
 * false if the client is rate-limited or quarantined. Fails closed
 * (returns false) on allocation failure or invalid input.
 */
bool session_check_rate_limit(SessionLedger *ledger, const char *client_id);

/*
 * Add `score` (> 0) to the client's cumulative threat score. When it reaches
 * THREAT_QUARANTINE_THRESHOLD the whole session is quarantined.
 */
void session_record_threat(SessionLedger *ledger, const char *client_id, int score);

bool session_is_quarantined(SessionLedger *ledger, const char *client_id);
int  session_get_threat_score(SessionLedger *ledger, const char *client_id);

/* Human-in-the-loop release: clears quarantine flag, threat score and kill-chain state.
 * Returns true if the session existed; releasing an unknown one is a harmless no-op. */
bool session_release_quarantine(SessionLedger *ledger, const char *client_id);

/* Current CLOCK_MONOTONIC seconds, the time base the ledger and the FSM use. */
time_t session_now(void);

/*
 * Kill-chain FSM step for one observed phase at `now`; the bonus (if any) is
 * returned in `out` and is NOT added to the threat score (the caller combines
 * it with the command's own score and calls session_record_threat once).
 * Returns false only if the session cannot be created (OOM / bad input).
 */
bool session_fsm_observe(SessionLedger *ledger, const char *client_id, AttackPhase observed,
                         time_t now, FsmStep *out);

/*
 * Like session_fsm_observe, for one event with artifact provenance. A DEFINE
 * event records the artifact; a RUN event is linked to it (step->linked) and,
 * when `provenance` is true and the artifact is locally built and the session
 * has shown no RECON/DISCOVERY, the bonus is capped at FSM_LOCAL_BUILD_BONUS.
 */
bool session_fsm_event(SessionLedger *ledger, const char *client_id, const FsmEvent *ev,
                       bool provenance, time_t now, FsmStep *out);

/* Read-only view of one session, for the operator dashboard. */
typedef struct {
    char        client_id[64];
    AttackPhase phase;            /* after time decay as of the snapshot time */
    int         threat_score;
    bool        quarantined;
    uint32_t    requests;
} SessionInfo;

/* Copies up to `max` sessions that have a non-IDLE phase, a threat score or a
 * quarantine; returns the number written. Quiet sessions are not listed. */
size_t session_snapshot(SessionLedger *ledger, SessionInfo *out, size_t max, time_t now);

void session_ledger_destroy(SessionLedger *ledger);

#endif
