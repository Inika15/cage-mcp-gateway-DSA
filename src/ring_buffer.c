#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ring_buffer.h"
#include "common.h"

#include <errno.h>
#include <string.h>

/*
 * Condition-variable clock selection.
 * Linux/BSD: condvars are switched to CLOCK_MONOTONIC so wall-clock jumps
 * (NTP, manual changes) cannot stretch or shrink the 2000 ms hold.
 * macOS has no pthread_condattr_setclock, so there we translate the monotonic
 * deadline into a CLOCK_REALTIME absolute time just before waiting.
 */
#if defined(__APPLE__)
#define CAGE_COND_USES_REALTIME 1
#endif

static void deadline_to_cond_abstime(const struct timespec *mono_deadline,
                                     struct timespec *out)
{
#ifdef CAGE_COND_USES_REALTIME
    struct timespec mono_now, real_now;
    clock_gettime(CLOCK_MONOTONIC, &mono_now);
    clock_gettime(CLOCK_REALTIME, &real_now);
    int64_t remain_ns = cage_timespec_diff_ns(mono_deadline, &mono_now);
    if (remain_ns < 0)
        remain_ns = 0;
    *out = real_now;
    out->tv_sec  += (time_t)(remain_ns / NSEC_PER_SEC);
    out->tv_nsec += (long)(remain_ns % NSEC_PER_SEC);
    if (out->tv_nsec >= NSEC_PER_SEC) {
        out->tv_sec += 1;
        out->tv_nsec -= NSEC_PER_SEC;
    }
#else
    *out = *mono_deadline;
#endif
}

void queue_init(CircularQueue *q)
{
    if (!q)
        return;

    /* Deliberately no memset of items[]: ~8.5 MB, every slot is fully
     * overwritten on enqueue. */
    q->head = 0;
    q->tail = 0;
    q->count = 0;
    q->closed = false;
    q->next_id = 1;

    pthread_mutex_init(&q->lock, NULL);

    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
#ifndef CAGE_COND_USES_REALTIME
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
#endif
    pthread_cond_init(&q->not_empty, &attr);
    pthread_cond_init(&q->not_full, &attr);
    pthread_condattr_destroy(&attr);
}

bool queue_enqueue(CircularQueue *q, const QueueItem *item)
{
    if (!q || !item)
        return false;

    pthread_mutex_lock(&q->lock);

    if (q->closed || q->count >= QUEUE_CAPACITY) {
        pthread_mutex_unlock(&q->lock);
        return false;
    }

    QueueItem *slot = &q->items[q->tail];
    *slot = *item;

    /* Defensive: guarantee NUL termination of caller-supplied buffers. */
    slot->client_id[sizeof(slot->client_id) - 1] = '\0';
    slot->raw_payload[MAX_PAYLOAD_LEN - 1] = '\0';
    slot->canonical_payload[MAX_PAYLOAD_LEN - 1] = '\0';
    slot->matched_rule[sizeof(slot->matched_rule) - 1] = '\0';

    slot->id = q->next_id++;
    cage_now_monotonic(&slot->enqueue_time);
    slot->target_release_time = slot->enqueue_time;
    cage_timespec_add_ms(&slot->target_release_time, QUARANTINE_HOLD_MS);
    slot->status = STATUS_PENDING;

    q->tail = (q->tail + 1) % QUEUE_CAPACITY;
    q->count++;

    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);
    return true;
}

bool queue_requeue(CircularQueue *q, const QueueItem *item)
{
    if (!q || !item)
        return false;

    pthread_mutex_lock(&q->lock);
    while (q->count >= QUEUE_CAPACITY && !q->closed)
        pthread_cond_wait(&q->not_full, &q->lock);

    if (q->closed) {
        pthread_mutex_unlock(&q->lock);
        return false;
    }

    q->items[q->tail] = *item;          /* stamps deliberately untouched */
    q->tail = (q->tail + 1) % QUEUE_CAPACITY;
    q->count++;

    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);
    return true;
}

/* Caller holds q->lock and has verified q->count > 0. */
static void pop_locked(CircularQueue *q, QueueItem *out_item)
{
    if (out_item)
        *out_item = q->items[q->head];
    q->head = (q->head + 1) % QUEUE_CAPACITY;
    q->count--;
    pthread_cond_signal(&q->not_full);
}

bool queue_dequeue(CircularQueue *q, QueueItem *out_item)
{
    if (!q)
        return false;

    pthread_mutex_lock(&q->lock);
    while (q->count == 0 && !q->closed)
        pthread_cond_wait(&q->not_empty, &q->lock);

    if (q->count == 0) { /* closed and drained */
        pthread_mutex_unlock(&q->lock);
        return false;
    }

    pop_locked(q, out_item);
    pthread_mutex_unlock(&q->lock);
    return true;
}

bool queue_dequeue_timed(CircularQueue *q, QueueItem *out_item,
                         const struct timespec *deadline)
{
    if (!q || !deadline)
        return false;

    pthread_mutex_lock(&q->lock);
    while (q->count == 0 && !q->closed) {
        struct timespec abs;
        deadline_to_cond_abstime(deadline, &abs);
        int rc = pthread_cond_timedwait(&q->not_empty, &q->lock, &abs);
        if (rc == ETIMEDOUT)
            break;
    }

    if (q->count == 0) { /* timeout, or closed and drained */
        pthread_mutex_unlock(&q->lock);
        return false;
    }

    pop_locked(q, out_item);
    pthread_mutex_unlock(&q->lock);
    return true;
}

bool queue_try_dequeue(CircularQueue *q, QueueItem *out_item)
{
    if (!q)
        return false;

    pthread_mutex_lock(&q->lock);
    if (q->count == 0) {
        pthread_mutex_unlock(&q->lock);
        return false;
    }
    pop_locked(q, out_item);
    pthread_mutex_unlock(&q->lock);
    return true;
}

int queue_size(CircularQueue *q)
{
    if (!q)
        return 0;
    pthread_mutex_lock(&q->lock);
    int n = q->count;
    pthread_mutex_unlock(&q->lock);
    return n;
}

void queue_close(CircularQueue *q)
{
    if (!q)
        return;
    pthread_mutex_lock(&q->lock);
    q->closed = true;
    pthread_cond_broadcast(&q->not_empty);
    pthread_cond_broadcast(&q->not_full);
    pthread_mutex_unlock(&q->lock);
}

void queue_destroy(CircularQueue *q)
{
    if (!q)
        return;
    queue_close(q);
    pthread_cond_destroy(&q->not_empty);
    pthread_cond_destroy(&q->not_full);
    pthread_mutex_destroy(&q->lock);
}
