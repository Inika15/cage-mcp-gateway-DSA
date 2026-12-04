#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "entropy.h"

#include <pthread.h>
#include <string.h>

#define LOG_TABLE_MAX 4096u /* covers MAX_PAYLOAD_LEN */

static uint32_t g_log2_tab[LOG_TABLE_MAX + 1];
static pthread_once_t g_tab_once = PTHREAD_ONCE_INIT;

/* log2(x) in Q16.16 using integer arithmetic only. */
static uint32_t log2_q16_compute(uint32_t x)
{
    uint32_t ip = 0, frac = 0;
    uint64_t y;
    int i;

    if (x <= 1)
        return 0;
    while ((x >> (ip + 1)) != 0)
        ip++;                                   /* floor(log2 x) */

    y = ((uint64_t)x << 30) >> ip;              /* mantissa in [1,2) as Q30 */
    for (i = 0; i < 16; i++) {                  /* one fractional bit per squaring */
        y = (y * y) >> 30;
        frac <<= 1;
        if (y >= ((uint64_t)2 << 30)) {
            y >>= 1;
            frac |= 1u;
        }
    }
    return (ip << 16) | frac;
}

static void build_table(void)
{
    uint32_t i;
    g_log2_tab[0] = 0;
    for (i = 1; i <= LOG_TABLE_MAX; i++)
        g_log2_tab[i] = log2_q16_compute(i);
}

uint32_t entropy_log2_q16(uint32_t x)
{
    pthread_once(&g_tab_once, build_table);
    return (x <= LOG_TABLE_MAX) ? g_log2_tab[x] : log2_q16_compute(x);
}

uint32_t entropy_q16(const unsigned char *data, size_t len)
{
    uint32_t cnt[256];
    uint64_t sum = 0;
    uint32_t ln, avg;
    size_t i;

    if (!data || len < 2 || len > 0x7FFFFFFFu)
        return 0;

    memset(cnt, 0, sizeof(cnt));
    for (i = 0; i < len; i++)
        cnt[data[i]]++;

    for (i = 0; i < 256; i++)
        if (cnt[i] > 1)
            sum += (uint64_t)cnt[i] * entropy_log2_q16(cnt[i]);

    ln  = entropy_log2_q16((uint32_t)len);
    avg = (uint32_t)(sum / len);
    return (avg >= ln) ? 0 : ln - avg;
}

static bool is_token_delim(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' ||
           c == '|' || c == '&' || c == '(' || c == ')' || c == '<' ||
           c == '>' || c == '`';
}

bool entropy_scan(const char *text, size_t len, EntropyHit *worst)
{
    EntropyHit best;
    size_t i = 0;

    memset(&best, 0, sizeof(best));
    if (!text) {
        if (worst) *worst = best;
        return false;
    }

    while (i < len) {
        size_t s, tl;
        if (is_token_delim((unsigned char)text[i])) { i++; continue; }
        s = i;
        while (i < len && !is_token_delim((unsigned char)text[i]))
            i++;
        tl = i - s;
        if (tl > ENTROPY_MIN_TOKEN_LEN) {
            uint32_t h = entropy_q16((const unsigned char *)text + s, tl);
            if (h > best.entropy_q16 || best.length == 0) {
                best.offset = s;
                best.length = tl;
                best.entropy_q16 = h;
            }
        }
    }

    if (worst)
        *worst = best;
    return best.length > 0 && best.entropy_q16 >= ENTROPY_THRESHOLD_Q16;
}
