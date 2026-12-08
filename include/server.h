#ifndef SERVER_H
#define SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "aho_corasick.h"
#include "allowlist.h"
#include "fsm.h"
#include "mcp_parser.h"
#include "hash_table.h"
#include "ring_buffer.h"

/*
 * THE_CAGE server: three cooperating threads around two ring buffers.
 *
 *   clients --> [Receiver] --ingress queue--> [Inspector] --release queue--> [Dispatcher] --> on_release
 *               poll(), framing                parse, ledger,                 holds each verified
 *               TCP + stream fds               canonicalize, AC, entropy      command until
 *                                                                             enqueue + hold_ms
 *
 * Only tools/call on shell/SQL tools are inspected, rate-limited and held.
 * Every other well-formed message is passed through with NO hold, but still
 * goes through the same FIFO so ordering is preserved (a "cancelled"
 * notification can never overtake the call it refers to).
 *
 * Fail-closed rules: malformed input, oversize payloads, a session that
 * becomes quarantined or a client that disconnects while its command is held,
 * and server shutdown all DROP held commands; nothing is ever released early
 * or "on the way out".
 *
 * Wire format: newline-delimited JSON-RPC (any whitespace between messages is
 * accepted; replies end with '\n'). Messages must be < MAX_PAYLOAD_LEN bytes.
 */

#define SERVER_MAX_CLIENTS 64
#define SERVER_CANCEL_RING 256

typedef struct {
    /* Called from the Inspector once a command has passed inspection and
     * entered its hold window (item->id identifies it for server_cancel). */
    void (*on_verified)(const QueueItem *item, void *ctx);

    /* Called from the Dispatcher when the hold has elapsed and the command is
     * released to the host. `item->raw_payload` is the verified JSON.
     * `released_at` is the CLOCK_MONOTONIC release instant. */
    void (*on_release)(const QueueItem *item, const struct timespec *released_at, void *ctx);

    /* Called for every dropped message; item->status, item->matched_rule and
     * item->threat_score say why. The client has already been answered. */
    void (*on_drop)(const QueueItem *item, void *ctx);

    void *ctx;
} CageHooks;

typedef struct {
    const char *bind_addr;       /* IPv4 literal, e.g. "127.0.0.1"; NULL => no TCP listener */
    uint16_t    port;            /* 0 => ephemeral (see server_port)                         */
    int         hold_ms;         /* <= 0 => QUARANTINE_HOLD_MS (2000)                        */
    bool        per_connection_sessions; /* false: session = peer IP (a ban survives reconnects)
                                            true:  session = "ip:port"                       */
    bool        strict_dynamic;  /* deny commands the canonicalizer could not fully resolve
                                    ($var, $(..), `..`, {a,b})                               */
    const AhoCorasickAutomaton *rules; /* built automaton; not owned, must outlive the server */
    CageHooks   hooks;

    /* TCP authentication. When auth_token is set, every connection accepted on
     * the listener must send, as its FIRST message, exactly
     *     {"cage_auth":"<token>"}
     * within auth_timeout_ms (<= 0 => 5000). Anything else, a wrong token or
     * silence closes the connection without a reply and counts as an auth
     * failure. Streams added with server_add_stream*() are trusted and never
     * need this. Token: 16..128 chars of [A-Za-z0-9._~-]; server_create()
     * returns NULL for anything else. NULL => no authentication.            */
    const char *auth_token;
    int         auth_timeout_ms;

    /* Policy (Phase 8). `mode` selects what decides a command (see allowlist.h):
     * blocklist = signatures + entropy, allowlist = approved prefixes only,
     * hybrid = both. Anything but blocklist needs `allowlist`. Not owned. */
    CageMode         mode;
    const Allowlist *allowlist;

    /* Tool names to inspect; NULL => the built-in table. Not owned. */
    const McpToolSet *tools;

    /* Kill-chain FSM (Phase 7) is ON unless this is set (used by the ablation study). */
    bool        disable_fsm;
    bool        disable_provenance;
    unsigned    caps;            /* CAP_* classes to enforce (0 = off)                        */
} CageConfig;

#define SERVER_AUTH_TOKEN_MIN 16
#define SERVER_AUTH_TOKEN_MAX 128
#define SERVER_AUTH_PENDING_MAX 8   /* connections allowed to sit unauthenticated at once */

/* True if `tok` is an acceptable token (length and character set). */
bool server_auth_token_valid(const char *tok);

typedef struct {
    uint64_t received;           /* complete messages framed                          */
    uint64_t protocol_errors;    /* bad framing / oversize: connection closed         */
    uint64_t busy_rejects;       /* ingress queue full                                */
    uint64_t inspected;
    uint64_t passed_through;     /* forwarded without a hold                          */
    uint64_t held;               /* commands that entered a hold window               */
    uint64_t released;
    uint64_t dropped_malicious;  /* signature / entropy / strict-dynamic / oversize   */
    uint64_t dropped_malformed;
    uint64_t dropped_rate_limit;
    uint64_t dropped_quarantine; /* session quarantined (at inspection or during hold)*/
    uint64_t dropped_cancelled;  /* server_cancel()                                   */
    uint64_t dropped_disconnect; /* client went away while its message was pending    */
    uint64_t dropped_shutdown;
    uint64_t inspect_ns_total;   /* time spent in the inspection pipeline             */
    uint64_t inspect_ns_max;
    uint64_t release_early;      /* held commands released before their deadline (must be 0) */
    uint64_t release_late_ns_max;/* worst lateness of a release vs its deadline       */
    uint64_t auth_failures;      /* TCP connections closed for failing the handshake  */
} ServerStats;

/* Verdict of the content-inspection pipeline for one command string. */
typedef struct {
    bool        deny;
    int         score;         /* threat points this command earns (even if allowed) */
    int         severity;      /* highest rule severity matched, 0 = none            */
    unsigned    canon_flags;   /* CANON_FLAG_* observed while normalizing            */
    const char *reason;        /* client-facing denial text when deny, else NULL     */
    char        rule[128];     /* matched pattern or detector name                   */
    char        canonical[MAX_PAYLOAD_LEN]; /* the text the rules actually saw       */
} CageVerdict;

/*
 * Run exactly the inspection the server applies to a tools/call command:
 * canonicalize, match `rules` (one trailing blank appended), entropy scan and,
 * if `strict_dynamic`, refuse unresolved expansions. `sql` lower-cases first.
 * Commands of MAX_PAYLOAD_LEN bytes or more are denied as not inspectable.
 */
void cage_inspect_text(const AhoCorasickAutomaton *rules, const char *text, size_t len,
                       bool sql, bool strict_dynamic, CageVerdict *out);

/* Inspection policy: the same pipeline, with the stage switches the ablation
 * study needs. A zeroed `disable` means every stage is on. */
#define CAGE_NO_CANON   1u    /* match the raw text (no canonicalization)        */
#define CAGE_NO_ENTROPY 2u    /* skip the Q16.16 entropy detector                */
#define CAGE_NO_PROVENANCE 4u /* kill-chain FSM without artifact provenance (ablation) */

typedef struct {
    const AhoCorasickAutomaton *rules;     /* may be NULL in CAGE_MODE_ALLOWLIST */
    CageMode         mode;
    const Allowlist *allowlist;            /* required unless mode == blocklist  */
    bool             strict_dynamic;
    unsigned         disable;
    unsigned         caps;                 /* CAP_* classes to enforce; 0 = capability detector off */
} CagePolicy;

void cage_inspect_policy(const CagePolicy *pol, const char *text, size_t len, bool sql,
                         CageVerdict *out);

/*
 * The per-command decision exactly as the Inspector makes it, minus rate
 * limiting: cage_inspect_policy(), then (if `use_fsm`) the kill-chain FSM on
 * the canonical text, then session_record_threat() with the command's score
 * plus any FSM bonus. `out->score` includes the bonus. Denies when the policy
 * does, or when an FSM bonus left the session quarantined (reason "Kill-chain
 * escalation", rule "kill-chain FROM->TO"). Does NOT check whether the session
 * was already quarantined; the server does that first.
 */
void cage_inspect_session(const CagePolicy *pol, SessionLedger *ledger, const char *client_id,
                          bool use_fsm, const char *text, size_t len, bool sql, time_t now,
                          CageVerdict *out);

typedef struct CageServer CageServer;

/* Allocates queues and ledger, binds the listener (if bind_addr). NULL on error. */
CageServer *server_create(const CageConfig *cfg);

/* Actual TCP port (useful when cfg.port was 0); 0 if there is no listener. */
uint16_t server_port(const CageServer *s);

/* Starts the Receiver, Inspector and Dispatcher threads. Ignores SIGPIPE. */
bool server_start(CageServer *s);

/*
 * Serve an already-open stream (e.g. stdin/stdout for stdio MCP, a socketpair,
 * or two pipes). The server never closes these fds; the caller owns them.
 * `name` becomes the session identity.
 */
bool server_add_stream(CageServer *s, int in_fd, int out_fd, const char *name);

/* Same, and returns the connection token (for server_send / server_client_active). */
bool server_add_stream_t(CageServer *s, int in_fd, int out_fd, const char *name,
                         uint64_t *token_out);

/* True while the connection behind `conn_token` is still open. */
bool server_client_active(CageServer *s, uint64_t conn_token);

/* Send raw bytes (include your own '\n') to a connection by token; false if gone. */
bool server_send(CageServer *s, uint64_t conn_token, const char *data, size_t len);

/* Human-in-the-loop revocation: the held command with this id is dropped and
 * its client answered with an error. Safe to call at any time. */
bool server_cancel(CageServer *s, uint64_t item_id);

/* The session ledger (e.g. to session_release_quarantine() after review). */
SessionLedger *server_ledger(CageServer *s);

void server_get_stats(CageServer *s, ServerStats *out);

/* Graceful, idempotent: stop accepting, drain the inspector, DROP everything
 * still held (answering each client), join all threads, close sockets. */
void server_stop(CageServer *s);

void server_destroy(CageServer *s);

#endif
