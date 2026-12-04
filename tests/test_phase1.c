#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "aho_corasick.h"
#include "common.h"
#include "hash_table.h"
#include "ring_buffer.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int checks = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

/* ---------------------------------------------------------------- ring */
#define PRODUCED 5000

static void *producer(void *arg)
{
    CircularQueue *q = arg;
    QueueItem *it = calloc(1, sizeof(*it));
    for (int i = 0; i < PRODUCED; ) {
        snprintf(it->raw_payload, sizeof(it->raw_payload), "cmd-%d", i);
        if (queue_enqueue(q, it))
            i++;
        else
        {
            struct timespec nap = {0, 50000L}; /* 50 us backpressure */
            nanosleep(&nap, NULL);
        }
    }
    free(it);
    return NULL;
}

static void test_ring(void)
{
    CircularQueue *q = malloc(sizeof(*q));
    CHECK(q);
    queue_init(q);

    QueueItem *in = calloc(1, sizeof(*in));
    QueueItem *out = calloc(1, sizeof(*out));

    /* FIFO + stamping */
    for (int i = 0; i < 3; i++) {
        snprintf(in->raw_payload, sizeof(in->raw_payload), "item-%d", i);
        CHECK(queue_enqueue(q, in));
    }
    CHECK(queue_size(q) == 3);
    CHECK(queue_dequeue(q, out));
    CHECK(strcmp(out->raw_payload, "item-0") == 0);
    CHECK(out->id == 1 && out->status == STATUS_PENDING);
    int64_t hold = cage_timespec_diff_ns(&out->target_release_time, &out->enqueue_time);
    CHECK(hold == (int64_t)QUARANTINE_HOLD_MS * 1000000);
    CHECK(queue_try_dequeue(q, out) && strcmp(out->raw_payload, "item-1") == 0);
    CHECK(queue_try_dequeue(q, out) && strcmp(out->raw_payload, "item-2") == 0);
    CHECK(!queue_try_dequeue(q, out));

    /* Fill to capacity, then overflow is rejected; wraparound works */
    for (int i = 0; i < QUEUE_CAPACITY; i++)
        CHECK(queue_enqueue(q, in));
    CHECK(!queue_enqueue(q, in));
    for (int i = 0; i < 10; i++)
        CHECK(queue_try_dequeue(q, out));
    for (int i = 0; i < 10; i++)
        CHECK(queue_enqueue(q, in));
    while (queue_try_dequeue(q, out)) {}
    CHECK(queue_size(q) == 0);

    /* Timed dequeue on empty queue times out close to the deadline */
    struct timespec start, dl, end;
    cage_now_monotonic(&start);
    dl = start;
    cage_timespec_add_ms(&dl, 100);
    CHECK(!queue_dequeue_timed(q, out, &dl));
    cage_now_monotonic(&end);
    int64_t waited_ms = cage_timespec_diff_ns(&end, &start) / 1000000;
    CHECK(waited_ms >= 99 && waited_ms < 150);

    /* Producer/consumer: ordering preserved across threads */
    pthread_t t;
    pthread_create(&t, NULL, producer, q);
    for (int i = 0; i < PRODUCED; i++) {
        CHECK(queue_dequeue(q, out));
        char expect[32];
        snprintf(expect, sizeof(expect), "cmd-%d", i);
        CHECK(strcmp(out->raw_payload, expect) == 0);
    }
    pthread_join(t, NULL);

    /* Close wakes a blocked consumer */
    queue_close(q);
    CHECK(!queue_dequeue(q, out));
    CHECK(!queue_enqueue(q, in));

    queue_destroy(q);
    free(in);
    free(out);
    free(q);
    printf("  ring_buffer      OK\n");
}

/* --------------------------------------------------------- aho-corasick */
static void test_ac(void)
{
    AhoCorasickAutomaton *ac = ac_init();
    CHECK(ac);
    char m[AC_MATCHED_PATTERN_MAX];
    int sev = 0;

    CHECK(!ac_insert_pattern(ac, "", 1));
    CHECK(!ac_insert_pattern(ac, "x", 0));
    CHECK(!ac_insert_pattern(ac, "x", 4));
    CHECK(!ac_search(ac, "anything", m, &sev)); /* not built yet */

    CHECK(ac_insert_pattern(ac, "rm -rf /", SEVERITY_CRITICAL));
    CHECK(ac_insert_pattern(ac, "rm", SEVERITY_WARNING));
    CHECK(ac_insert_pattern(ac, "/etc/shadow", SEVERITY_CRITICAL));
    CHECK(ac_insert_pattern(ac, "id_rsa", SEVERITY_SUSPICIOUS));
    CHECK(ac_insert_pattern(ac, "abcd", SEVERITY_WARNING));
    CHECK(ac_insert_pattern(ac, "bc", SEVERITY_SUSPICIOUS));   /* suffix of prefix */
    CHECK(ac_insert_pattern(ac, "c", SEVERITY_WARNING));
    CHECK(ac_insert_pattern(ac, "rm", SEVERITY_SUSPICIOUS));   /* dup: severity upgrades */
    CHECK(ac->pattern_count == 7);

    ac_build_failure_links(ac);
    CHECK(ac->built);
    CHECK(!ac_insert_pattern(ac, "late", 1)); /* closed after build */

    /* Prefers the highest severity among all matches */
    CHECK(ac_search(ac, "sudo rm -rf / --no-preserve-root", m, &sev));
    CHECK(sev == SEVERITY_CRITICAL && strcmp(m, "rm -rf /") == 0);

    /* Duplicate pattern kept the higher severity */
    CHECK(ac_search(ac, "rm file", m, &sev));
    CHECK(sev == SEVERITY_SUSPICIOUS && strcmp(m, "rm") == 0);

    /* Failure-link / dictionary-link behaviour: "bc" is inside "abcd" */
    CHECK(ac_search(ac, "xxabcxx", m, &sev));
    CHECK(sev == SEVERITY_SUSPICIOUS && strcmp(m, "bc") == 0);

    /* Mismatch recovery: partial "rm -rf " then restart into /etc/shadow */
    CHECK(ac_search(ac, "rm -rf /etc/shadow", m, &sev));
    CHECK(sev == SEVERITY_CRITICAL);
    CHECK(ac_search(ac, "cat ~/.ssh/id_rsa", m, &sev));
    CHECK(sev == SEVERITY_SUSPICIOUS && strcmp(m, "id_rsa") == 0);

    CHECK(!ac_search(ac, "ls -la /home/user", m, &sev));
    CHECK(!ac_search(ac, "", m, &sev));

    /* Length-bounded API handles embedded NULs and truncation */
    const char blob[] = {'a', '\0', '/', 'e', 't', 'c', '/', 's', 'h', 'a', 'd', 'o', 'w'};
    char small[5];
    CHECK(ac_search_n(ac, blob, sizeof(blob), small, sizeof(small), &sev));
    CHECK(strcmp(small, "/etc") == 0 && sev == SEVERITY_CRITICAL);

    /* NULL out-params are tolerated */
    CHECK(ac_search(ac, "rm -rf /", NULL, NULL));

    /* Binary-safe bytes >= 0x80 must not index negatively */
    CHECK(!ac_search(ac, "\xff\xfe\x80 safe", m, &sev));

    ac_destroy(ac);
    printf("  aho_corasick     OK\n");
}

/* ----------------------------------------------------------- hash table */
static void test_hash(void)
{
    CHECK(hash_djb2((const unsigned char *)"") == 5381u);
    CHECK(hash_djb2((const unsigned char *)"a") == 177670u);

    SessionLedger *l = session_ledger_init();
    CHECK(l);

    /* Rate limit: 15 allowed, 16th denied, other clients unaffected */
    for (int i = 0; i < MAX_REQUESTS_PER_WINDOW; i++)
        CHECK(session_check_rate_limit(l, "agent-A"));
    CHECK(!session_check_rate_limit(l, "agent-A"));
    CHECK(session_check_rate_limit(l, "agent-B"));

    /* Window rollover restores quota */
    sleep(RATE_LIMIT_WINDOW_SEC + 1);
    CHECK(session_check_rate_limit(l, "agent-A"));

    /* Threat accumulation -> quarantine -> release */
    session_record_threat(l, "agent-C", 4);
    CHECK(!session_is_quarantined(l, "agent-C"));
    session_record_threat(l, "agent-C", 6);
    CHECK(session_is_quarantined(l, "agent-C"));
    CHECK(session_get_threat_score(l, "agent-C") == 10);
    CHECK(!session_check_rate_limit(l, "agent-C"));
    session_release_quarantine(l, "agent-C");
    CHECK(session_check_rate_limit(l, "agent-C"));

    /* Many sessions force chained buckets */
    char id[64];
    for (int i = 0; i < 20000; i++) {
        snprintf(id, sizeof(id), "client-%d", i);
        CHECK(session_check_rate_limit(l, id));
    }
    CHECK(l->total_sessions >= 20000);
    CHECK(!session_is_quarantined(l, "never-seen"));

    session_ledger_destroy(l);
    printf("  hash_table       OK\n");
}

int main(void)
{
    printf("THE_CAGE Phase 1 tests\n");
    test_ring();
    test_ac();
    test_hash();
    printf("All %d checks passed.\n", checks);
    return 0;
}
