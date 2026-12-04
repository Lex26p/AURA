/* Observer linked only into temporary diagnostic images. Each thread owns its
   buffer; the coordinator writes the trace once, after all joins and drops. */
#define _POSIX_C_SOURCE 200809L
#include "q4_probe.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef struct { const char *tag; uint64_t wall, cpu, a, b; } Event;
typedef struct {
    Event *rows;
    size_t used, capacity;
    uint64_t wait[DOMAINS], held[DOMAINS];
} Lane;
static Lane lanes[32];
static _Atomic size_t count;
static _Thread_local Lane *local;
_Thread_local uint64_t o5_tick, o5_floor, o5_work;

static uint64_t stamp(clockid_t clock) {
    struct timespec t;
    if (clock_gettime(clock, &t)) abort();
    return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
}
static Lane *lane(void) {
    if (!local) {
        size_t id = atomic_fetch_add(&count, 1);
        if (id >= sizeof lanes / sizeof *lanes) abort();
        local = &lanes[id];
    }
    return local;
}
static void append(Event e) {
    Lane *l = lane();
    if (l->used == l->capacity) {
        l->capacity = l->capacity ? 2*l->capacity : 1024;
        l->rows = realloc(l->rows, l->capacity * sizeof e);
        if (!l->rows) abort();
    }
    l->rows[l->used++] = e;
}
void mark(const char *tag, uint64_t a, uint64_t b) {
    append((Event){tag,stamp(CLOCK_MONOTONIC),0,a,b});
}
void boundary(const char *tag, uint64_t a, uint64_t b) {
    append((Event){tag,stamp(CLOCK_MONOTONIC),stamp(CLOCK_THREAD_CPUTIME_ID),a,b});
}
void o5_mark_job(uint64_t id, uint64_t phase) {
    boundary("phase",id,phase);
    if (phase == 2 && o5_work) {
        mark("mulTSC",o5_work,o5_floor);
        o5_work=0;
    }
}
#define ACQUIRE(name,type,op) \
    int name(Domain d, type *ptr) { \
        Lane *l=lane(); uint64_t start=stamp(CLOCK_MONOTONIC); \
        int status=op(ptr); uint64_t acquired=stamp(CLOCK_MONOTONIC); \
        if (!status) { l->wait[d]=acquired-start; l->held[d]=acquired; } \
        else mark("lockRefused",d,status); \
        return status; \
    }
ACQUIRE(o5_mlock,pthread_mutex_t,pthread_mutex_lock)
ACQUIRE(rdlock,pthread_rwlock_t,pthread_rwlock_rdlock)
ACQUIRE(wrlock,pthread_rwlock_t,pthread_rwlock_wrlock)
ACQUIRE(trywrlock,pthread_rwlock_t,pthread_rwlock_trywrlock)

static void release(Domain d) {
    static const char *tags[]={"channelLock","guardLock","ticketLock","regionLock","epochLock","gateLock"};
    Lane *l=lane();
    uint64_t now=stamp(CLOCK_MONOTONIC);
    append((Event){tags[d],now,0,l->wait[d],now-l->held[d]});
}
int o5_munlock(Domain d, pthread_mutex_t *m) { release(d); return pthread_mutex_unlock(m); }
int rwunlock(Domain d, pthread_rwlock_t *m) { release(d); return pthread_rwlock_unlock(m); }
int cond(Domain d, pthread_cond_t *c, pthread_mutex_t *m) {
    release(d);
    mark("park",d,0);
    int status=pthread_cond_wait(c,m);
    uint64_t acquired=stamp(CLOCK_MONOTONIC);
    lane()->held[d]=acquired;
    lane()->wait[d]=UINT64_MAX; /* cond_wait includes atomic mutex reacquisition */
    append((Event){"return",acquired,0,d,0});
    return status;
}

__attribute__((destructor)) static void save(void) {
    const char *path=getenv("AURA_O5_EVENTS");
    if (!path) return;
    FILE *out=fopen(path,"w");
    if (!out) abort();
    for (size_t i=0;i<count;i++) {
        for (size_t j=0;j<lanes[i].used;j++) {
            Event *e=&lanes[i].rows[j];
            if (fprintf(out,"%lu %s %lu %lu %lu %lu\n",(unsigned long)i,e->tag,
                 (unsigned long)e->wall,(unsigned long)e->cpu,(unsigned long)e->a,
                 (unsigned long)e->b)<0) abort();
        }
        free(lanes[i].rows);
    }
    if (fclose(out)) abort();
}
