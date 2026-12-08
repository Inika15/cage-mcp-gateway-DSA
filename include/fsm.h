#ifndef FSM_H
#define FSM_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/*
 * Multi-stage kill-chain finite state machine.
 *
 * Individual commands are often benign ("whoami", "chmod +x build.sh"); the
 * ORDER in which one client issues them is what gives an intrusion away:
 *
 *     RECON -> DISCOVERY -> STAGING -> EXEC_EXFIL
 *
 * Every canonicalized command segment is classified into one phase (or none).
 * Each session carries a tiny state (current phase, timestamp, phase mask).
 * A segment that moves the session FORWARD inside FSM_WINDOW_SEC earns a
 * bonus from the 5x5 weight matrix below; the bonus is added to the session's
 * cumulative threat score, so a rapid escalation crosses the quarantine
 * threshold while a lone "whoami" never does. A session that stays idle for
 * FSM_WINDOW_SEC starts over from IDLE (time decay). Phases never move
 * backwards inside the window (monotonic).
 *
 * Everything here is pure (no allocation, no clock reads, no locking); the
 * session ledger owns the state and passes the time in, which keeps it
 * deterministic and unit-testable.
 */

typedef enum {
    FSM_PHASE_IDLE = 0,
    FSM_PHASE_RECON,        /* whoami id uname ps env printenv                      */
    FSM_PHASE_DISCOVERY,    /* find, ls /etc, netstat, ss, cat /etc/passwd          */
    FSM_PHASE_STAGING,      /* chmod +x, base64 -d, curl, wget, mkfifo, gcc         */
    FSM_PHASE_EXEC_EXFIL,   /* sudo, nc, scp, python, sh, bash, ./binary            */
    FSM_PHASE_COUNT
} AttackPhase;

typedef AttackPhase FsmPhase;

#define FSM_WINDOW_SEC 30

typedef struct {
    AttackPhase phase;       /* furthest phase reached inside the window */
    time_t      last_phase_ts; /* monotonic seconds of the last non-backward step */
    uint8_t     phase_mask;  /* bit (1 << phase) for every phase seen in the window */
} FsmState;

/*
 * Artifact provenance. A STAGING command that fetches a file from the network
 * (curl -o X, wget URL) or compiles one (gcc -o X) DEFINES an artifact with an
 * origin; a later EXEC command that runs it (./X, bash X, python3 X) is LINKED
 * to it. Running a fetched file is the dropper pattern; running a file the same
 * session just compiled from local source is an ordinary build-and-run, so when
 * the session has shown no reconnaissance or discovery the escalation for that
 * link is capped at FSM_LOCAL_BUILD_BONUS instead of the full STAGING->EXEC price.
 */
#define FSM_ART_NAME        48
#define FSM_MAX_ARTIFACTS   6
#define FSM_LOCAL_BUILD_BONUS 2

typedef enum { FSM_ORIGIN_NONE = 0, FSM_ORIGIN_REMOTE, FSM_ORIGIN_LOCAL } FsmOrigin;
typedef enum { FSM_OP_NONE = 0, FSM_OP_DEFINE, FSM_OP_RUN } FsmOp;

typedef struct {
    AttackPhase phase;
    FsmOp       op;
    FsmOrigin   origin;          /* for FSM_OP_DEFINE */
    char        name[FSM_ART_NAME]; /* artifact file name (last path component) */
} FsmEvent;

typedef struct {
    char    name[FSM_ART_NAME];
    uint8_t origin;              /* FsmOrigin */
} FsmArtifact;

/* Result of one transition. */
typedef struct {
    int         bonus;       /* threat points earned by this step (>= 0)  */
    AttackPhase from, to;    /* phase before / after the step              */
    int         decayed;     /* 1 if the window had expired and was reset  */
    FsmOrigin   linked;      /* origin of the artifact this EXEC ran, if linked */
    int         demoted;     /* 1 if the local-build cap lowered the bonus  */
} FsmStep;

/* Bonus weights, indexed [from][to]; a forward move only. See fsm.c. */
extern const int FSM_WEIGHT[FSM_PHASE_COUNT][FSM_PHASE_COUNT];

/* Extra points when EXEC_EXFIL is reached after RECON, DISCOVERY and STAGING were all seen. */
#define FSM_FULL_CHAIN_BONUS 2

const char *fsm_phase_name(AttackPhase p);

void fsm_init(FsmState *st);

/*
 * Apply one observed phase at time `now` (monotonic seconds). IDLE
 * observations are ignored. Returns the step taken (bonus 0 if the observed
 * phase is not ahead of the current one).
 */
FsmStep fsm_step(FsmState *st, AttackPhase observed, time_t now);

/* Same decay rule without an observation: the phase a viewer should see at `now`. */
AttackPhase fsm_effective_phase(const FsmState *st, time_t now);

/*
 * Classify one canonicalized command SEGMENT (no ; | & separators) by its first
 * word(s). Returns FSM_PHASE_IDLE when the segment is not part of the chain.
 */
AttackPhase fsm_classify_segment(const char *seg, size_t len);

/*
 * Like fsm_classify_command, but each event also carries the artifact it defines
 * or runs. Segments with no phase and no artifact are skipped.
 */
size_t fsm_command_events(const char *cmd, size_t len, FsmEvent *out, size_t max);

/*
 * Split a canonicalized command on ; | & newline ` $( ( ) and classify every
 * segment, in order. Writes at most `max` phases to `out` (IDLE segments are
 * skipped) and returns the count.
 */
size_t fsm_classify_command(const char *cmd, size_t len, AttackPhase *out, size_t max);

#endif
