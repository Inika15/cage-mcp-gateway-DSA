#ifndef RING_BUFFER_H
#define RING_BUFFER_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#define QUEUE_CAPACITY 1024
#define MAX_PAYLOAD_LEN 4096

typedef enum {
    STATUS_PENDING,
    STATUS_INSPECTING,
    STATUS_VERIFIED_WAITING,
    STATUS_RELEASED,
    STATUS_DROPPED_MALICIOUS,
    STATUS_DROPPED_RATE_LIMIT
} PayloadStatus;

typedef struct {
    uint64_t id;
    char client_id[64];
    char raw_payload[MAX_PAYLOAD_LEN];
    char canonical_payload[MAX_PAYLOAD_LEN];
    struct timespec enqueue_time;        /* CLOCK_MONOTONIC */
    struct timespec target_release_time; /* enqueue_time + QUARANTINE_HOLD_MS */
    PayloadStatus status;
    int threat_score;
    char matched_rule[128];
    uint64_t conn_token;                 /* routes replies to the originating connection */
} QueueItem;

/*
 * NOTE: sizeof(CircularQueue) is ~8.5 MB (1024 * sizeof(QueueItem)).
 * Allocate it on the heap or statically, never on a thread stack.
 */
typedef struct {
    QueueItem items[QUEUE_CAPACITY];
    int head;
    int tail;
    int count;
    bool closed;       /* set by queue_close(); wakes all waiters   */
    uint64_t next_id;  /* monotonically increasing item id          */
    pthread_mutex_t lock;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
} CircularQueue;

void queue_init(CircularQueue *q);

/*
 * Non-blocking enqueue (copies *item into the ring).
 * Assigns item->id, stamps enqueue_time and target_release_time
 * (enqueue + QUARANTINE_HOLD_MS) from CLOCK_MONOTONIC and sets status to
 * STATUS_PENDING. Returns false if the queue is full or closed
 * (backpressure: the caller decides whether to drop or retry).
 */
bool queue_enqueue(CircularQueue *q, const QueueItem *item);

/*
 * Pipeline hand-off between stages: like queue_enqueue, but it BLOCKS while
 * the queue is full and preserves id, enqueue_time, target_release_time and
 * status exactly as given (so the quarantine clock keeps running from the
 * original arrival). Returns false only if the queue is closed.
 */
bool queue_requeue(CircularQueue *q, const QueueItem *item);

/* Blocking dequeue. Returns false only when the queue is closed AND empty. */
bool queue_dequeue(CircularQueue *q, QueueItem *out_item);

/*
 * Dequeue, waiting until the absolute CLOCK_MONOTONIC `deadline`.
 * Returns false on timeout, or if closed and empty.
 */
bool queue_dequeue_timed(CircularQueue *q, QueueItem *out_item,
                         const struct timespec *deadline);

/* Non-blocking dequeue. */
bool queue_try_dequeue(CircularQueue *q, QueueItem *out_item);

int  queue_size(CircularQueue *q);

/* Reject further enqueues and wake all blocked consumers (graceful shutdown). */
void queue_close(CircularQueue *q);

void queue_destroy(CircularQueue *q);

#endif
