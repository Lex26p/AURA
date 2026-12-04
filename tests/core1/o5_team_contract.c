/* Linux qualification of the shipping R15 team gate and event generation. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

typedef void (*Step)(uint64_t *, const uint64_t **);
extern uint64_t aura_exec_run(uint64_t,Step);
extern uint64_t aura_exec_group_epoch(void);
extern uint64_t aura_exec_group_wait(uint64_t);
extern uint64_t aura_exec_group_notify(void);
extern int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
extern int __real_pthread_join(pthread_t,void **);
extern int __real_pthread_cond_wait(pthread_cond_t *,pthread_mutex_t *);

static unsigned starts,joins,refuse_second;
static atomic_uint visits[4];
static pthread_mutex_t observed_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t observed_changed=PTHREAD_COND_INITIALIZER;
static unsigned waiting;
static _Thread_local int watch_next_wait;

int __wrap_pthread_create(pthread_t *id,const pthread_attr_t *attr,void *(*start)(void *),void *arg) {
    ++starts;
    if (refuse_second && starts==2) return EAGAIN;
    return __real_pthread_create(id,attr,start,arg);
}

int __wrap_pthread_join(pthread_t id,void **result) {
    int err=__real_pthread_join(id,result);
    if (!err) ++joins;
    return err;
}

int __wrap_pthread_cond_wait(pthread_cond_t *changed,pthread_mutex_t *lock) {
    if (watch_next_wait) {
        watch_next_wait=0;
        assert(!pthread_mutex_lock(&observed_lock));
        ++waiting;
        assert(!pthread_cond_signal(&observed_changed));
        assert(!pthread_mutex_unlock(&observed_lock));
    }
    return __real_pthread_cond_wait(changed,lock);
}

static void job(uint64_t *result,const uint64_t **args) {
    assert(**args<4);
    atomic_fetch_add(&visits[**args],1);
    *result=0;
}

static void *wait_for_event(void *arg) {
    uint64_t epoch=*(uint64_t *)arg;
    watch_next_wait=1;
    assert(!aura_exec_group_wait(epoch));
    return NULL;
}

int main(void) {
    refuse_second=1;
    assert(aura_exec_run(4,job)==EAGAIN && starts==2 && joins==1);
    for (unsigned i=0;i<4;++i) assert(!atomic_load(&visits[i]));
    refuse_second=0;
    assert(!aura_exec_run(4,job) && starts==6 && joins==5);
    for (unsigned i=0;i<4;++i) assert(atomic_load(&visits[i])==1);
    /* Notify while every observer still holds its sampled generation. The
       last observer keeps the production mutex until the atomic cond_wait. */
    for (unsigned cycle=0;cycle<3;++cycle) {
        pthread_t readers[4];
        uint64_t epoch=aura_exec_group_epoch();
        waiting=0;
        for (unsigned i=0;i<4;++i) assert(!pthread_create(readers+i,NULL,wait_for_event,&epoch));
        assert(!pthread_mutex_lock(&observed_lock));
        while (waiting<4) assert(!pthread_cond_wait(&observed_changed,&observed_lock));
        assert(!pthread_mutex_unlock(&observed_lock));
        assert(!aura_exec_group_notify());
        for (unsigned i=0;i<4;++i) assert(!pthread_join(readers[i],NULL));
        assert(aura_exec_group_epoch()==epoch+1);
        /* A subscriber that arrives after publication must also return. */
        assert(!aura_exec_group_wait(epoch));
    }
    puts("rollback 1 joined, 0 callbacks; retry 4 joined once; broadcast 3 x 4; late waiter 3");
    return 0;
}
