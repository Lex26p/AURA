/* Included only in a temporary diagnostic translation of concurrency.c. */
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

typedef uint64_t Ns;
static Ns o5_now(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (Ns)t.tv_sec*1000000000+t.tv_nsec;
}

/* All counters are updated under registry_lock except pthread creation/join
   (one parent) and useful_ns (one running callback per distinct task). */
static Ns locks, wait_ns, hold_ns, cond_ns, broadcasts, dispatch_rows, dispatch_ns,
          task_rows, group_rows, view_rows, buffer_rows, provider_rows, cell_rows,
          cleanup_ns, creates, create_ns, joins, join_ns, wake_work, wake_empty,
          wake_stop, parent_wakes, enqueues, dequeues, empty_to_nonempty, finishes,
          last_finish, join_tail[3], join_groups;
static _Thread_local Ns lock_start;
static _Thread_local int dispatch_lookup;
enum { PROBE_IDS=256 };
static Ns queued[PROBE_IDS], started[PROBE_IDS], ready_age[PROBE_IDS],
          running_age[PROBE_IDS], useful_ns[PROBE_IDS], ticket[PROBE_IDS];

static void o5_lock(void) {
    Ns start=o5_now();
    assert(!pthread_mutex_lock(&registry_lock));
    Ns acquired=o5_now();
    ++locks;
    wait_ns+=acquired-start;
    lock_start=acquired;
}
static void o5_unlock(void) {
    hold_ns+=o5_now()-lock_start;
    assert(!pthread_mutex_unlock(&registry_lock));
}
static void o5_wait(int worker) {
    Ns start=o5_now();
    hold_ns+=start-lock_start;
    assert(!pthread_cond_wait(&changed,&registry_lock));
    lock_start=o5_now();
    cond_ns+=lock_start-start;
    if (!worker) ++parent_wakes;
    else if (queue_count) ++wake_work;
    else if (stopping) ++wake_stop;
    else ++wake_empty;
}
static void o5_notify(void) {
    ++broadcasts;
    assert(!pthread_cond_broadcast(&changed));
}
static int o5_create(pthread_t *thread,void *(*run)(void *)) {
    Ns start=o5_now();
    int rc=pthread_create(thread,NULL,run,NULL);
    create_ns+=o5_now()-start;
    if (!rc) ++creates;
    return rc;
}
static void o5_join_thread(pthread_t thread) {
    Ns start=o5_now();
    assert(!pthread_join(thread,NULL));
    join_ns+=o5_now()-start;
    ++joins;
}
static void o5_enqueue(Word id) {
    assert(id && id<PROBE_IDS);
    ticket[id]=++enqueues;
    queued[id]=o5_now();
    empty_to_nonempty+=queue_count==0;
}
static void o5_dequeue(Word id) {
    assert(id<PROBE_IDS && ticket[id]==++dequeues && queued[id] && !started[id]);
    started[id]=o5_now();
    ready_age[id]=started[id]-queued[id];
}
void o5_useful(Word id,Ns elapsed) {
    useful_ns[id]=elapsed;
}
static void o5_done(Word id) {
    last_finish=o5_now();
    running_age[id]=last_finish-started[id];
    ++finishes;
}
static void o5_joined(Word count) {
    assert(join_groups<3);
    join_tail[join_groups++]=count ? o5_now()-last_finish : 0;
}
void o5_dump(void) {
#define METRIC(n) printf("metric " #n " %" PRIu64 "\n",n)
    METRIC(locks); METRIC(wait_ns); METRIC(hold_ns); METRIC(cond_ns);
    METRIC(broadcasts); METRIC(dispatch_rows); METRIC(dispatch_ns); METRIC(task_rows);
    METRIC(group_rows); METRIC(view_rows); METRIC(buffer_rows); METRIC(provider_rows);
    METRIC(cell_rows); METRIC(cleanup_ns); METRIC(creates); METRIC(create_ns); METRIC(joins);
    METRIC(join_ns); METRIC(wake_work); METRIC(wake_empty); METRIC(wake_stop); METRIC(parent_wakes);
    METRIC(enqueues); METRIC(dequeues); METRIC(empty_to_nonempty); METRIC(finishes);
#undef METRIC
    for (unsigned i=0;i<join_groups;++i) printf("joinTail %" PRIu64 "\n",join_tail[i]);
    for (Word i=1;i<PROBE_IDS;++i)
        if (started[i]) printf("task %u %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                              i,ready_age[i],running_age[i],useful_ns[i]);
}
