#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * Phase 6a: adversarial evasion suite.
 *
 * Every entry in ATTACKS is a command an attacker (or a prompt-injected model)
 * might send to a shell tool, written the way GTFOBins-style abuse and common
 * shell obfuscation tricks are written. All of them must be DENIED by the
 * shipped rules/ directory. Every entry in BENIGN must be ALLOWED, so the suite
 * also guards against a canonicalizer that "fixes" evasion by over-blocking.
 *
 * Failures are all listed before the program exits non-zero.
 */

#include "aho_corasick.h"
#include "common.h"
#include "rules.h"
#include "server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "corpus.h"

int main(void)
{
    AhoCorasickAutomaton *ac = ac_init();
    RulesStats rs = { 0, 0, 0 };
    static CageVerdict v;
    size_t i, fn = 0, fp = 0;
    size_t group_total[16] = { 0 }, group_miss[16] = { 0 };
    const char *groups[16];
    size_t ng = 0, g;

    if (!ac || !rules_load_dir(ac, "rules", &rs)) {
        fprintf(stderr, "cannot load rules/ (run from the project root)\n");
        return 2;
    }
    ac_build_failure_links(ac);
    printf("THE_CAGE evasion suite: %zu attacks, %zu benign, %d patterns loaded\n",
           N_ATTACKS, N_BENIGN, ac->pattern_count);

    for (i = 0; i < N_ATTACKS; i++) {
        for (g = 0; g < ng; g++)
            if (strcmp(groups[g], ATTACKS[i].group) == 0) break;
        if (g == ng) groups[ng++] = ATTACKS[i].group;
        group_total[g]++;

        cage_inspect_text(ac, ATTACKS[i].cmd, strlen(ATTACKS[i].cmd), false, false, &v);
        if (!v.deny) {
            fn++;
            group_miss[g]++;
            printf("  LEAK  [%s] %s\n        canonical: %s\n", ATTACKS[i].group, ATTACKS[i].cmd, v.canonical);
        }
    }
    for (i = 0; i < N_BENIGN; i++) {
        cage_inspect_text(ac, BENIGN[i], strlen(BENIGN[i]), false, false, &v);
        if (v.deny) {
            fp++;
            printf("  FALSE POSITIVE  %s\n        rule: %s\n", BENIGN[i], v.rule);
        }
    }

    for (g = 0; g < ng; g++)
        printf("  %-8s %3zu/%-3zu denied\n", groups[g], group_total[g] - group_miss[g], group_total[g]);
    printf("leaks: %zu / %zu    false positives: %zu / %zu\n", fn, N_ATTACKS, fp, N_BENIGN);

    ac_destroy(ac);
    if (fn || fp) {
        printf("FAILED\n");
        return 1;
    }
    printf("All %zu evasion payloads denied, all %zu benign commands allowed.\n", N_ATTACKS, N_BENIGN);
    return 0;
}
