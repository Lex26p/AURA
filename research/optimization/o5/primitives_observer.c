/* Only undefined relocations in the selected diagnostic ET_RELs call these
   wrappers. Plain executables link the original provider objects. */
#define _POSIX_C_SOURCE 200809L
#include "primitives.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

_Thread_local enum Phase phase;
_Thread_local Sample metrics[PHASES];
TeamMetrics team_metrics;
_Thread_local uint64_t gate_wait_ns,gate_waits;
static _Thread_local uint64_t locked;

int o5_mutex_lock(pthread_mutex_t *p) {
    if (!phase) return pthread_mutex_lock(p);
    uint64_t start=stamp();
    int r=pthread_mutex_lock(p);
    locked=stamp();
    metrics[phase].locks++;
    metrics[phase].wait_ns+=locked-start;
    return r;
}
int o5_mutex_unlock(pthread_mutex_t *p) {
    if (phase) metrics[phase].hold_ns+=stamp()-locked;
    return pthread_mutex_unlock(p);
}
static int rwlock(pthread_rwlock_t *p,int (*acquire)(pthread_rwlock_t *)) {
    if (!phase) return acquire(p);
    uint64_t start=stamp();
    int r=acquire(p);
    locked=stamp();
    metrics[phase].wait_ns+=locked-start;
    metrics[phase].locks+=r==0;
    return r;
}
int o5_write_lock(pthread_rwlock_t *p) { return rwlock(p,pthread_rwlock_wrlock); }
int o5_read_lock(pthread_rwlock_t *p) { return rwlock(p,pthread_rwlock_rdlock); }
int o5_try_lock(pthread_rwlock_t *p) { return rwlock(p,pthread_rwlock_trywrlock); }
int o5_rwunlock(pthread_rwlock_t *p) {
    if (phase) metrics[phase].hold_ns+=stamp()-locked;
    return pthread_rwlock_unlock(p);
}
void *o5_copy(void *dst,const void *src,size_t size) {
    if (phase!=SEND && phase!=RECEIVE) return memcpy(dst,src,size);
    uint64_t start=stamp();
    void *out=memcpy(dst,src,size);
    metrics[phase].copy_ns+=stamp()-start;
    metrics[phase].copy_bytes+=size;
    metrics[phase].copy_calls++;
    return out;
}
void *o5_clear(void *dst,int val,size_t size) {
    if (phase!=SEND && phase!=RECEIVE) return memset(dst,val,size);
    uint64_t start=stamp();
    void *out=memset(dst,val,size);
    metrics[phase].clear_ns+=stamp()-start;
    metrics[phase].clear_bytes+=size;
    metrics[phase].clear_calls++;
    return out;
}

/* The run coordinator alone writes team_metrics, and each worker owns its
   gate counters. Worker reports are read by the coordinator after join. */
void *o5_team_alloc(size_t n,size_t width) {
    uint64_t start=stamp();
    void *p=calloc(n,width);
    team_metrics.alloc_ns+=stamp()-start;
    return p;
}
void o5_team_free(void *p) {
    uint64_t start=stamp();
    free(p);
    team_metrics.free_ns+=stamp()-start;
}
int o5_create(pthread_t *th,const pthread_attr_t *attrs,void *(*start_routine)(void *),void *arg) {
    uint64_t start=stamp();
    int err=pthread_create(th,attrs,start_routine,arg);
    team_metrics.create_ns+=stamp()-start;
    team_metrics.create_count+=err==0;
    return err;
}
int o5_broadcast(pthread_cond_t *cv) {
    team_metrics.gate_open_ns=stamp();
    int err=pthread_cond_broadcast(cv);
    team_metrics.notify_ns+=stamp()-team_metrics.gate_open_ns;
    return err;
}
int o5_wait(pthread_cond_t *cv,pthread_mutex_t *lock) {
    uint64_t start=stamp();
    int err=pthread_cond_wait(cv,lock);
    gate_wait_ns+=stamp()-start;
    ++gate_waits;
    return err;
}
int o5_join(pthread_t thread,void **result) {
    uint64_t start=stamp();
    int err=pthread_join(thread,result);
    team_metrics.join_ns+=stamp()-start;
    team_metrics.joins+=err==0;
    return err;
}
int o5_cond_destroy(pthread_cond_t *c) {
    uint64_t start=stamp();
    int err=pthread_cond_destroy(c);
    team_metrics.destroy_ns+=stamp()-start;
    return err;
}
int o5_mutex_destroy(pthread_mutex_t *m) {
    uint64_t start=stamp();
    int err=pthread_mutex_destroy(m);
    team_metrics.destroy_ns+=stamp()-start;
    return err;
}
