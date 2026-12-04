#ifndef COMMON_H
#define COMMON_H

/* THE_CAGE - global macros, return codes, time helpers (pure C99 + POSIX). */

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- Return codes ------------------------------------------------------ */
#define CAGE_OK            0
#define CAGE_ERR_NOMEM    -1
#define CAGE_ERR_INVALID  -2
#define CAGE_ERR_FULL     -3
#define CAGE_ERR_CLOSED   -4

/* ---- Tunables ---------------------------------------------------------- */
#define QUARANTINE_HOLD_MS          2000   /* Temporal Quarantine Buffer window */
#define THREAT_QUARANTINE_THRESHOLD 10     /* cumulative score => session ban   */

/* Severity levels used by the Aho-Corasick rule engine */
#define SEVERITY_WARNING     1
#define SEVERITY_SUSPICIOUS  2
#define SEVERITY_CRITICAL    3

/* ---- ANSI colour helpers ---------------------------------------------- */
#define C_RESET  "\x1b[0m"
#define C_RED    "\x1b[31m"
#define C_GREEN  "\x1b[32m"
#define C_YELLOW "\x1b[33m"
#define C_CYAN   "\x1b[36m"

/*
 * Logging: strictly C99 (no GNU ##__VA_ARGS__). Each line is formatted into a
 * buffer and written with ONE fwrite, so lines from different threads never
 * interleave mid-line. Always pass a format string as the first argument.
 */
static inline void cage_log(const char *tag, const char *fmt, ...)
{
    char line[1024];
    va_list ap;
    int n = snprintf(line, sizeof(line), "%s", tag);
    size_t len = (n > 0 && (size_t)n < sizeof(line)) ? (size_t)n : 0;

    va_start(ap, fmt);
    n = vsnprintf(line + len, sizeof(line) - len - 1, fmt, ap);
    va_end(ap);
    if (n > 0) {
        len += ((size_t)n < sizeof(line) - len - 1) ? (size_t)n : sizeof(line) - len - 2;
    }
    line[len++] = '\n';
    fwrite(line, 1, len, stderr);
}

#define LOG_INFO(...)  cage_log(C_CYAN   "[CAGE:INFO] "  C_RESET, __VA_ARGS__)
#define LOG_WARN(...)  cage_log(C_YELLOW "[CAGE:WARN] "  C_RESET, __VA_ARGS__)
#define LOG_ERROR(...) cage_log(C_RED    "[CAGE:ERROR] " C_RESET, __VA_ARGS__)

/* ---- Monotonic time helpers ------------------------------------------- */
#define NSEC_PER_SEC 1000000000L

static inline void cage_now_monotonic(struct timespec *ts)
{
    clock_gettime(CLOCK_MONOTONIC, ts);
}

static inline void cage_timespec_add_ms(struct timespec *ts, long ms)
{
    ts->tv_sec  += ms / 1000;
    ts->tv_nsec += (ms % 1000) * 1000000L;
    if (ts->tv_nsec >= NSEC_PER_SEC) {
        ts->tv_sec  += 1;
        ts->tv_nsec -= NSEC_PER_SEC;
    }
}

/* a - b in nanoseconds (may be negative) */
static inline int64_t cage_timespec_diff_ns(const struct timespec *a,
                                            const struct timespec *b)
{
    return (int64_t)(a->tv_sec - b->tv_sec) * NSEC_PER_SEC
         + (int64_t)(a->tv_nsec - b->tv_nsec);
}

#endif /* COMMON_H */
