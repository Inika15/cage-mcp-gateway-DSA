#ifndef TELEMETRY_H
#define TELEMETRY_H

#include <stdbool.h>
#include <stdint.h>

#include "ring_buffer.h"
#include "server.h"

/*
 * Operator dashboard backend: one thread, one tiny HTTP/1.1 server (loopback
 * only) that serves the three files in ui/ and exposes:
 *
 *   GET  /events           Server-Sent Events: hold / release / drop events,
 *                          a 1 Hz "stats" event, and a replay of recent history
 *   GET  /api/stats        ServerStats as JSON
 *   POST /api/cancel/<id>  revoke a held command (header "X-Cage: 1" required)
 *
 * Security: bound to 127.0.0.1 only; requests whose Host header is not a
 * loopback name are refused (DNS rebinding); the one state-changing endpoint
 * needs a custom header, which a cross-site page cannot send without a CORS
 * preflight that this server never approves. Only index.html, style.css and
 * app.js are ever served - no path is taken from the request.
 *
 * telemetry_emit() never blocks the pipeline: it copies a bounded JSON line
 * into a ring under a short mutex and pokes the thread through a pipe.
 */

typedef struct Telemetry Telemetry;

typedef enum { TEL_HOLD, TEL_RELEASE, TEL_DROP } TelKind;

/*
 * NULL on failure (port busy, bad ui_dir, invalid token...). `srv` is used for
 * cancel and stats.
 *
 * `token` (see server_auth_token_valid for the allowed form) turns on
 * authentication for EVERY request, files included: a request is accepted if it
 * carries `Authorization: Bearer <token>` or the cookie `cage_ui=<token>`.
 * Visiting  /?token=<token>  sets that cookie (HttpOnly, SameSite=Strict) and
 * redirects to /, which is how a person logs in from a browser. NULL disables
 * authentication (loopback-only protection remains).
 */
Telemetry *telemetry_create(uint16_t port, const char *ui_dir, int hold_ms, CageServer *srv,
                            const char *token);
uint16_t   telemetry_port(const Telemetry *t);
bool       telemetry_start(Telemetry *t);

/* Thread-safe, non-blocking. `held_ms` is only meaningful for TEL_RELEASE. */
void telemetry_emit(Telemetry *t, TelKind kind, const QueueItem *item, double held_ms);

void telemetry_stop(Telemetry *t);   /* idempotent; joins the thread */
void telemetry_destroy(Telemetry *t);

#endif
