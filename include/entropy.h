#ifndef ENTROPY_H
#define ENTROPY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Shannon entropy anomaly detector, integer-only (no floating point, no libm):
 *
 *     H(X) = -sum_i P(x_i) log2 P(x_i)  =  log2(n) - (1/n) * sum_i c_i log2(c_i)
 *
 * with c_i the count of byte value i in a token of n bytes. log2 is computed
 * in Q16.16 fixed point (16 fractional bits) by the classic bit-by-bit
 * squaring method and cached in a table built once (thread-safe).
 * Result range: 0 .. 8 bits/byte, i.e. 0 .. 8 * 65536 in Q16.16.
 */

#define ENTROPY_Q16_ONE        65536u
#define ENTROPY_MIN_TOKEN_LEN  24u                         /* token must be longer than this */
#define ENTROPY_THRESHOLD_Q16  (4u * 65536u + 32768u)      /* 4.5 bits per byte              */

/* Shannon entropy of data[0..len) in Q16.16 bits/byte. Returns 0 for len < 2. */
uint32_t entropy_q16(const unsigned char *data, size_t len);

typedef struct {
    size_t   offset;       /* byte offset of the most anomalous token */
    size_t   length;       /* its length                              */
    uint32_t entropy_q16;  /* its entropy                             */
} EntropyHit;

/*
 * Split text into shell tokens (blank ; | & ( ) < > ` delimit) and evaluate
 * every token longer than ENTROPY_MIN_TOKEN_LEN. Returns true if any token's
 * entropy >= ENTROPY_THRESHOLD_Q16 (an "Obfuscated Payload Anomaly"), and
 * fills *worst (may be NULL) with the highest-entropy long token seen
 * (zeroed if there was none).
 */
bool entropy_scan(const char *text, size_t len, EntropyHit *worst);

/* Fixed-point log2, exposed for testing: log2(x) * 65536, x >= 1. */
uint32_t entropy_log2_q16(uint32_t x);

#endif
