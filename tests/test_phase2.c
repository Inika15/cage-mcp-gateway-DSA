#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "aho_corasick.h"
#include "canonicalizer.h"
#include "common.h"
#include "entropy.h"
#include "ring_buffer.h" /* MAX_PAYLOAD_LEN */

#include <stdio.h>
#include <string.h>

static int checks = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

typedef struct {
    const char *in;
    const char *out;
    unsigned must;   /* flags that must be set                     */
    bool clean;      /* flags must be exactly 0                    */
    bool mal;        /* canonical form must hit the AC rule set    */
} Case;

#define Q  CANON_FLAG_QUOTES
#define ES CANON_FLAG_ESCAPES
#define IF CANON_FLAG_IFS
#define AN CANON_FLAG_ANSI_C
#define EM CANON_FLAG_EMPTY
#define WR CANON_FLAG_WRAPPER
#define PA CANON_FLAG_PATH
#define DY CANON_FLAG_DYNAMIC
#define BR CANON_FLAG_BRACE

static const Case CASES[] = {
    /* ---- quotes, escapes, whitespace ---- */
    { "rm -rf /",                       "rm -rf /",            0,  true,  true  },
    { "r\"\"m -r\"\"f /",               "rm -rf /",            Q,  false, true  },
    { "r''m -rf /",                     "rm -rf /",            Q,  false, true  },
    { "\"rm\" '-rf' \"/\"",             "rm -rf /",            Q,  false, true  },
    { "rm    -rf\t\t/",                 "rm -rf /",            0,  true,  true  },
    { "   rm -rf /   ",                 "rm -rf /",            0,  true,  true  },
    { "r\\m -rf /",                     "rm -rf /",            ES, false, true  },
    { "echo \"hello   world\"",         "echo hello world",    Q,  false, false },
    { "echo a\\\nb",                    "echo ab",             0,  false, false },
    { "ls\nrm -rf /",                   "ls;rm -rf /",         0,  true,  true  },
    { "echo \"abc",                     "echo abc",            Q,  false, false },
    { "",                               "",                    0,  true,  false },
    { "     ",                          "",                    0,  true,  false },
    { "ls -la /home/user",              "ls -la /home/user",   0,  true,  false },

    /* ---- IFS / empty expansion / ANSI-C ---- */
    { "cat${IFS}/etc/passwd",           "cat /etc/passwd",     IF, false, true  },
    { "cat$IFS/etc/passwd",             "cat /etc/passwd",     IF, false, true  },
    { "cat$IFS$9/etc/passwd",           "cat /etc/passwd",     IF | EM, false, true },
    { "cat${IFS%?}/etc/passwd",         "cat /etc/passwd",     IF, false, true  },
    { "c$@at /etc/shadow",              "cat /etc/shadow",     EM, false, true  },
    { "c${9}at /etc/shadow",            "cat /etc/shadow",     EM, false, true  },
    { "$'\\x72\\x6d' -rf /",            "rm -rf /",            AN, false, true  },
    { "$'\\162\\155' -rf /",            "rm -rf /",            AN, false, true  },
    { "rm -rf $'\\x2f'",                "rm -rf /",            AN, false, true  },

    /* ---- nested wrappers leave residual quoting that must be settled (fidelity-harness finding) ---- */
    { "eval 'eval '\"'\"'(r${9}m -rf /)'\"'\"''", "(rm -rf /)", WR | EM, false, true },
    { "bash -c 'sh -c '\"'\"'cat${IFS}/etc/shadow'\"'\"''", "cat /etc/shadow", WR, false, true },

    /* ---- path traversal ---- */
    { "cat /tmp/../etc/shadow",         "cat /etc/shadow",     PA, false, true  },
    { "cat /etc//shadow",               "cat /etc/shadow",     0,  false, true  },
    { "cat /etc/./shadow",              "cat /etc/shadow",     0,  false, true  },
    { "cat /a/b/../../etc/shadow",      "cat /etc/shadow",     PA, false, true  },
    { "cat /../../etc/shadow",          "cat /etc/shadow",     PA, false, true  },
    { "cat ../../etc/shadow",           "cat ../../etc/shadow",PA, false, true  },
    { "cat a/../../etc/shadow",         "cat ../etc/shadow",   PA, false, true  },
    { "cat ./foo",                      "cat ./foo",           0,  true,  false },
    { "cat --file=/tmp/../etc/shadow",  "cat --file=/etc/shadow", PA, false, true },
    { "cat /tmp/../etc/shadow;ls",      "cat /etc/shadow;ls",  PA, false, true  },
    { "curl http://example.com//a/../b","curl http://example.com//a/../b", 0, true, false },

    /* ---- interpreter wrappers ---- */
    { "bash -c \"rm -rf /\"",           "rm -rf /",            WR, false, true  },
    { "sh -c 'rm -rf /'",               "rm -rf /",            WR, false, true  },
    { "/bin/bash -lc \"rm -rf /\"",     "rm -rf /",            WR, false, true  },
    { "eval \"rm -rf /\"",              "rm -rf /",            WR, false, true  },
    { "bash -c \"bash -c 'rm -rf /'\"", "rm -rf /",            WR, false, true  },
    { "echo hi; bash -c \"rm -rf /\"",  "echo hi; rm -rf /",   WR, false, true  },
    { "sudo bash -c \"id\"",            "sudo id",             WR, false, false },
    { "sudo -u root sh -c \"id\"",      "sudo -u root id",     WR, false, false },
    { "env FOO=1 bash -c 'id'",         "env FOO=1 id",        WR, false, false },
    { "nohup sh -c \"id\" &",           "nohup id &",          WR, false, false },
    { "bash -c \"r\\\"\\\"m -rf /\"",   "rm -rf /",            WR, false, true  },
    { "b\"\"a's'h -c \"c''at${IFS}/tmp/../etc/shadow\"",
                                        "cat /etc/shadow",     WR | IF | PA | Q, false, true },
    { "bash -c",                        "",                    WR, false, false },
    { "bash script.sh",                 "bash script.sh",      0,  true,  false },
    { "bash -e script.sh -c",           "bash -e script.sh -c",0,  true,  false },

    /* ---- unresolvable constructs are reported, not guessed ---- */
    { "echo ${HOME}",                   "echo ${HOME}",        DY, false, false },
    { "echo `id`",                      "echo `id`",           DY, false, false },
    { "echo {a,b}",                     "echo {a,b}",          BR, false, false },
};
#define NCASES ((int)(sizeof(CASES) / sizeof(CASES[0])))

static AhoCorasickAutomaton *build_rules(void)
{
    AhoCorasickAutomaton *ac = ac_init();
    CHECK(ac);
    CHECK(ac_insert_pattern(ac, "rm -rf /", SEVERITY_CRITICAL));
    CHECK(ac_insert_pattern(ac, "/etc/shadow", SEVERITY_CRITICAL));
    CHECK(ac_insert_pattern(ac, "/etc/passwd", SEVERITY_SUSPICIOUS));
    ac_build_failure_links(ac);
    return ac;
}

static void test_canonicalizer(void)
{
    AhoCorasickAutomaton *ac = build_rules();
    char buf[MAX_PAYLOAD_LEN], again[MAX_PAYLOAD_LEN], m[AC_MATCHED_PATTERN_MAX];
    int sev, raw_evaded = 0, mal_total = 0, i;

    for (i = 0; i < NCASES; i++) {
        const Case *c = &CASES[i];
        unsigned fl = 0, fl2 = 0;
        size_t n, n2, inlen = strlen(c->in);

        memcpy(buf, c->in, inlen + 1);
        n = canon_normalize(buf, inlen, 0, &fl);

        if (strcmp(buf, c->out) != 0) {
            fprintf(stderr, "case %d: in=[%s]\n  got=[%s]\n  exp=[%s]\n", i, c->in, buf, c->out);
            CHECK(!"canonical output mismatch");
        }
        CHECK(n == strlen(c->out));
        CHECK(n <= inlen);                         /* never grows */
        CHECK((fl & c->must) == c->must);
        if (c->clean)
            CHECK(fl == 0);

        /* idempotence: canonical text is a fixed point */
        memcpy(again, buf, n + 1);
        n2 = canon_normalize(again, n, 0, &fl2);
        CHECK(n2 == n && strcmp(again, buf) == 0);

        if (c->mal) {
            mal_total++;
            CHECK(ac_search(ac, buf, m, &sev));    /* canonical form is caught */
            if (!ac_search(ac, c->in, m, &sev))
                raw_evaded++;                      /* ...while the raw form slips by */
        }
    }
    /* The canonicalizer must be doing real work: many raw payloads evade AC. */
    /* (Wrapper / "../etc/shadow" cases keep the signature visible as a
     * substring, so only quote, tab, backslash, ANSI-C, "//" and "/./"
     * obfuscations evade the raw scan: 11 at the time of writing.) */
    CHECK(raw_evaded >= 10);
    printf("  canonicalizer    OK  (%d cases; %d/%d malicious payloads evaded raw AC, 0 evaded canonical)\n",
           NCASES, raw_evaded, mal_total);

    /* embedded NUL bytes are dropped and flagged */
    {
        const char nul_in[] = { 'r', '\0', 'm', ' ', '-', 'r', 'f', ' ', '/' };
        unsigned fl = 0;
        size_t n;
        memcpy(buf, nul_in, sizeof(nul_in));
        n = canon_normalize(buf, sizeof(nul_in), 0, &fl);
        CHECK(n == 8 && strcmp(buf, "rm -rf /") == 0);
        CHECK(fl & CANON_FLAG_NUL);
        CHECK(canon_threat_weight(fl) >= 5);
    }

    /* lower-casing option (SQL) */
    {
        char sql[] = "DROP TABLE Users;";
        size_t n = canon_normalize(sql, strlen(sql), CANON_OPT_LOWERCASE, NULL);
        CHECK(n == 17 && strcmp(sql, "drop table users;") == 0);
    }

    /* threat weights: benign constructs cost nothing, evasion costs something */
    CHECK(canon_threat_weight(0) == 0);
    CHECK(canon_threat_weight(CANON_FLAG_QUOTES | CANON_FLAG_WRAPPER | CANON_FLAG_DYNAMIC) == 0);
    CHECK(canon_threat_weight(CANON_FLAG_IFS) > 0);
    CHECK(canon_threat_weight(CANON_FLAG_ANSI_C) > 0);

    /* unquoted wrapper chains are flattened in a single pass (not "deep") */
    {
        char chain[512] = "";
        unsigned fl = 0;
        int k;
        for (k = 0; k < 12; k++)
            strcat(chain, "bash -c ");
        strcat(chain, "id");
        canon_normalize(chain, strlen(chain), 0, &fl);
        CHECK(strcmp(chain, "id") == 0);
        CHECK((fl & CANON_FLAG_WRAPPER) && !(fl & CANON_FLAG_DEEP));
    }

    /*
     * Genuinely quoted nesting: bash -c "bash -c \"bash -c \\\"id\\\"\"" ...
     * Each level doubles the escaping, so each needs its own re-tokenize
     * pass. Moderate depth is fully resolved; extreme depth terminates, is
     * still reduced, and is flagged CANON_FLAG_DEEP.
     */
    {
        static char cur[1 << 17], nxt[1 << 17];
        int level, max_levels[2] = { 3, 10 };
        int run;
        for (run = 0; run < 2; run++) {
            unsigned fl = 0;
            size_t n, o;
            strcpy(cur, "id");
            for (level = 0; level < max_levels[run]; level++) {
                const char *p;
                o = 0;
                memcpy(nxt, "bash -c \"", 9);
                o = 9;
                for (p = cur; *p; p++) {
                    if (*p == '"' || *p == '\\')
                        nxt[o++] = '\\';
                    nxt[o++] = *p;
                }
                nxt[o++] = '"';
                nxt[o] = '\0';
                memcpy(cur, nxt, o + 1);
            }
            n = canon_normalize(cur, strlen(cur), 0, &fl);
            CHECK(n == 2 && strcmp(cur, "id") == 0);
            CHECK(fl & CANON_FLAG_WRAPPER);
            if (run == 0)
                CHECK(!(fl & CANON_FLAG_DEEP));
            else
                CHECK(fl & CANON_FLAG_DEEP);
        }
    }

    /* worst-case input: every byte special; must stay in bounds (ASan checks) */
    {
        char junk[MAX_PAYLOAD_LEN];
        size_t n;
        memset(junk, '\\', sizeof(junk) - 1);
        junk[sizeof(junk) - 1] = '\0';
        n = canon_normalize(junk, sizeof(junk) - 1, 0, NULL);
        CHECK(n <= sizeof(junk) - 1);
        memset(junk, '$', sizeof(junk) - 1);
        junk[sizeof(junk) - 1] = '\0';
        n = canon_normalize(junk, sizeof(junk) - 1, 0, NULL);
        CHECK(n <= sizeof(junk) - 1);
        memset(junk, '/', sizeof(junk) - 1);
        junk[sizeof(junk) - 1] = '\0';
        n = canon_normalize(junk, sizeof(junk) - 1, 0, NULL);
        CHECK(n == 1 && junk[0] == '/');
    }

    ac_destroy(ac);
}

static void test_entropy(void)
{
    unsigned char all[256 * 4], rep[100], hex16[64];
    char big[2 * ENTROPY_MIN_TOKEN_LEN + 200];
    uint32_t h;
    int i;
    EntropyHit hit;

    /* fixed-point log2 */
    CHECK(entropy_log2_q16(1) == 0);
    CHECK(entropy_log2_q16(2) == 65536);
    CHECK(entropy_log2_q16(8) == 3 * 65536);
    CHECK(entropy_log2_q16(1024) == 10 * 65536);
    h = entropy_log2_q16(3);
    CHECK(h >= 103871 && h <= 103873);             /* log2(3) * 65536 = 103872.7 */
    h = entropy_log2_q16(5000);                    /* beyond the cached table   */
    CHECK(h >= 805286 && h <= 805288);             /* log2(5000)*65536 = 805287.5 */
    h = entropy_log2_q16(1000);
    CHECK(h >= 653116 && h <= 653118);             /* 653117.6 */

    /* known distributions */
    for (i = 0; i < 256 * 4; i++) all[i] = (unsigned char)i;
    h = entropy_q16(all, sizeof(all));
    CHECK(h >= 8 * 65536 - 8 && h <= 8 * 65536);   /* uniform bytes -> 8 bits */
    memset(rep, 'A', sizeof(rep));
    CHECK(entropy_q16(rep, sizeof(rep)) == 0);
    for (i = 0; i < 100; i++) rep[i] = (i & 1) ? 'a' : 'b';
    h = entropy_q16(rep, sizeof(rep));
    CHECK(h >= 65536 - 4 && h <= 65536 + 4);      /* two symbols -> 1 bit    */
    for (i = 0; i < 64; i++) hex16[i] = (unsigned char)("0123456789abcdef"[i % 16]);
    h = entropy_q16(hex16, sizeof(hex16));
    CHECK(h >= 4 * 65536 - 8 && h <= 4 * 65536);   /* 16 symbols -> 4 bits    */
    CHECK(entropy_q16((const unsigned char *)"a", 1) == 0);
    CHECK(entropy_q16(NULL, 10) == 0);

    /* scanner: random base64 payloads are flagged */
    {
        const char *b1 = "TyskTmpQLemNrRgz2AiYfauTmn7s2iXRkQZ1wdWO9Qvu";
        const char *b2 = "GFp8JlKc3F/NCkxfluW8YA3WQarF1jsiTCFLBAMc+tY4";
        snprintf(big, sizeof(big), "echo %s | base64 -d | sh", b1);
        CHECK(entropy_scan(big, strlen(big), &hit));
        CHECK(hit.length == strlen(b1) && hit.offset == 5);
        CHECK(hit.entropy_q16 >= ENTROPY_THRESHOLD_Q16);
        snprintf(big, sizeof(big), "curl -d %s host", b2);
        CHECK(entropy_scan(big, strlen(big), NULL));
    }

    /* scanner: ordinary commands are not flagged */
    {
        const char *benign[] = {
            "ls -la /home/user/documents/projects/src/main/java/com/example",
            "git commit -m refactor_the_authentication_module_for_clarity",
            "cat /usr/local/share/applications/mimeinfo.cache",
            "sha256sum e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "python3 /opt/app/venv/lib/python3.11/site-packages/pip/__main__.py install",
            "echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ls -la",
            "",
        };
        for (i = 0; i < (int)(sizeof(benign) / sizeof(benign[0])); i++) {
            if (entropy_scan(benign[i], strlen(benign[i]), &hit)) {
                fprintf(stderr, "false positive: [%s] H=%u/65536\n", benign[i], hit.entropy_q16);
                CHECK(!"entropy false positive");
            }
        }
    }

    /* boundary: tokens must be LONGER than 24 bytes to be evaluated */
    CHECK(!entropy_scan("abcdefghijklmnopqrstuvwx", 24, NULL));    /* 24 distinct */
    CHECK(entropy_scan("abcdefghijklmnopqrstuvwxy", 25, &hit));    /* 25 distinct */
    CHECK(hit.length == 25);
    CHECK(!entropy_scan("abcdefghijklmnop qrstuvwxyz0123456789", 37, NULL)); /* split by blank */

    /* worst-hit selection and delimiters */
    {
        const char *s = "x;abcdefghijklmnopqrstuvwxy|AAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        CHECK(entropy_scan(s, strlen(s), &hit));
        CHECK(hit.offset == 2 && hit.length == 25);
    }
    printf("  entropy          OK\n");
}

static void test_pipeline_perf(void)
{
    AhoCorasickAutomaton *ac = build_rules();
    const char *payload =
        "b\"\"a's'h -c \"c''at${IFS}/tmp/../etc/shadow && echo "
        "TyskTmpQLemNrRgz2AiYfauTmn7s2iXRkQZ1wdWO9Qvu\"";
    char buf[MAX_PAYLOAD_LEN], m[AC_MATCHED_PATTERN_MAX];
    struct timespec t0, t1;
    const int N = 20000;
    int i, sev = 0, hits = 0;
    double us;

    cage_now_monotonic(&t0);
    for (i = 0; i < N; i++) {
        EntropyHit eh;
        size_t len = strlen(payload);
        memcpy(buf, payload, len + 1);
        len = canon_normalize(buf, len, 0, NULL);
        if (ac_search_n(ac, buf, len, m, sizeof(m), &sev)) hits++;
        if (entropy_scan(buf, len, &eh)) hits++;
    }
    cage_now_monotonic(&t1);
    us = (double)cage_timespec_diff_ns(&t1, &t0) / 1000.0 / N;

    CHECK(hits == 2 * N);
    CHECK(us < 800.0);  /* spec budget: < 0.8 ms per payload */
    printf("  pipeline         OK  (canonicalize + AC + entropy: %.2f us/payload)\n", us);
    ac_destroy(ac);
}

int main(void)
{
    printf("THE_CAGE Phase 2 tests\n");
    test_canonicalizer();
    test_entropy();
    test_pipeline_perf();
    printf("All %d checks passed.\n", checks);
    return 0;
}
