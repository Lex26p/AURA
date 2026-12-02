#define _XOPEN_SOURCE 700
#include "../../runtime/concurrency.h"
#include "../../runtime/allocation.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint32_t Word;
enum { WORKERS=2, PER_WORKER_PROVIDERS=40, PER_WORKER_BUFFERS=300, PER_WORKER_VIEWS=620 };
enum { PER_WORKER=PER_WORKER_PROVIDERS+PER_WORKER_BUFFERS+PER_WORKER_VIEWS };
static Word ids[WORKERS][PER_WORKER];
static pthread_barrier_t reached;

static void synchronize(pthread_barrier_t *barrier) {
    int status=pthread_barrier_wait(barrier);
    assert(!status || status==PTHREAD_BARRIER_SERIAL_THREAD);
}
static Word pool(Word tag,Word op,Word a,Word b,Word c,Word d) {
    Word n=aura_r6_safe_r5(op,a,b,c,d,0);
    assert(aura_r6_safe_r5(R5_STATUS,0,0,0,0,0)==tag);
    if (tag) assert(n==0);
    return n;
}
static Word task(Word tag,Word op,Word a,Word b,Word c,Word d) {
    Word n=aura_r6(op,a,b,c,d,0);
    assert(aura_r6(C_STATUS,0,0,0,0,0)==tag);
    return n;
}

Word aura_r6_step(Word fn,Word frame) {
    assert(fn==1);
    Word lane=task(C_OK,C_ARGUMENT,frame,0,0,0);
    assert(lane<WORKERS);
    Word *providers=ids[lane], *owners=providers+PER_WORKER_PROVIDERS;
    Word *views=owners+PER_WORKER_BUFFERS;
    for (Word i=0;i<PER_WORKER_PROVIDERS;++i)
        providers[i]=pool(R5_OK,R5_POOL_SIZED,i ? 1 : PER_WORKER_BUFFERS,4,0,0);
    for (Word i=0;i<PER_WORKER_BUFFERS;++i) {
        owners[i]=pool(R5_OK,R5_NEW,providers[0],4,1,4);
        pool(R5_OK,R5_PUSH,owners[i],1000*lane+i,0,0);
    }
    for (Word i=0;i<PER_WORKER_VIEWS;++i) views[i]=pool(R5_OK,R5_BORROW,owners[i%PER_WORKER_BUFFERS],0,1,0);
    synchronize(&reached);
    synchronize(&reached);
    for (Word i=0;i<PER_WORKER_VIEWS;++i) {
        assert(pool(R5_OK,R5_VREAD,views[i],0,0,0)==1000*lane+i%PER_WORKER_BUFFERS);
        pool(R5_OK,R5_END,views[i],0,0,0);
    }
    for (Word i=0;i<PER_WORKER_BUFFERS;++i) pool(R5_OK,R5_FREE,owners[i],providers[0],0,0);
    for (Word i=0;i<PER_WORKER_PROVIDERS;++i) pool(R5_OK,R5_CLOSE,providers[i],0,0,0);
    return task(C_OK,C_COMPLETE,frame,1,C_U8,0);
}

static int compare(const void *x,const void *y) {
    Word a=*(const Word *)x,b=*(const Word *)y;
    return a<b ? -1 : a>b;
}

static void check_workers(void) {
    assert(!setenv("AURA_WORKERS","2",1));
    assert(!pthread_barrier_init(&reached,NULL,WORKERS+1));
    Word group=task(C_OK,C_GROUP,WORKERS,0,0,0);
    Word children[WORKERS];
    for (Word i=0;i<WORKERS;++i) {
        children[i]=aura_r6(C_SPAWN,group,1,C_U32,i,0);
        assert(children[i] && !aura_r6(C_STATUS,0,0,0,0,0));
    }
    synchronize(&reached);
    Word keys[WORKERS*PER_WORKER];
    for (Word i=0;i<WORKERS;++i) {
        for (Word j=0;j<PER_WORKER;++j) keys[i*PER_WORKER+j]=ids[i][j];
        pool(R5_STALE_RESOURCE,R5_READ,ids[i][PER_WORKER_PROVIDERS],0,0,0);
    }
    qsort(keys,WORKERS*PER_WORKER,sizeof(Word),compare);
    for (Word i=1;i<WORKERS*PER_WORKER;++i) assert(keys[i]>keys[i-1]);
    assert(task(C_OK,C_PEAK,0,0,0,0)==WORKERS);
    synchronize(&reached);
    assert(task(C_OK,C_JOIN,group,0,0,0)==WORKERS);
    for (Word i=0;i<WORKERS;++i) assert(task(C_OK,C_RESULT,children[i],0,0,0)==1);
    task(C_OK,C_GROUP_DROP,group,0,0,0);
    task(C_OK,C_SHUTDOWN,0,0,0,0);
    assert(!pthread_barrier_destroy(&reached));
    puts("workers=2 simultaneous_providers=80 simultaneous_buffers=600 simultaneous_loans=1240 unique_handles=1920");
}

struct Race { Word owner,provider,status; };
static void *release_one(void *arg) {
    struct Race *r=arg;
    synchronize(&reached);
    Word ok=aura_r6_safe_r5(R5_FREE,r->owner,r->provider,0,0,0);
    r->status=aura_r6_safe_r5(R5_STATUS,0,0,0,0,0);
    assert(ok==(r->status==R5_OK));
    return NULL;
}
static void check_release(void) {
    Word p=pool(R5_OK,R5_HEAP,0,0,0,0),b=pool(R5_OK,R5_NEW,p,4,8,4);
    assert(!pthread_barrier_init(&reached,NULL,2));
    struct Race result[2]={{b,p,0},{b,p,0}};
    pthread_t workers[2];
    for (int i=0;i<2;++i) assert(!pthread_create(&workers[i],NULL,release_one,&result[i]));
    for (int i=0;i<2;++i) assert(!pthread_join(workers[i],NULL));
    assert((result[0].status==R5_OK && result[1].status==R5_STALE_RESOURCE) ||
           (result[1].status==R5_OK && result[0].status==R5_STALE_RESOURCE));
    assert(!pool(R5_OK,R5_USAGE,p,0,0,0));
    pool(R5_OK,R5_CLOSE,p,0,0,0);
    assert(!pthread_barrier_destroy(&reached));
    puts("concurrent_release=Ok,StaleResource provider_usage=0");
}

static void check_quotas(void) {
    assert(!setenv("AURA_CELLS","40",1));
    assert(!setenv("AURA_PORTS","41",1));
    Word cells[40],ports[41];
    for (Word i=0;i<40;++i) cells[i]=task(C_OK,C_MUTEX,i,0,0,0);
    task(C_RESOURCE_LIMIT,C_MUTEX,0,0,0,0);
    for (Word i=0;i<41;++i) ports[i]=task(C_OK,C_CHANNEL,C_U32,1,0,0);
    task(C_RESOURCE_LIMIT,C_CHANNEL,C_U32,1,0,0);
    for (Word i=0;i<40;++i) task(C_OK,C_MUTEX_DROP,cells[i],0,0,0);
    for (Word i=0;i<41;++i) task(C_OK,C_DESTROY,ports[i],0,0,0);
    task(C_OK,C_SHUTDOWN,0,0,0,0);
    puts("configured_cells=40 configured_ports=41 excess=ResourceLimit");
}

int main(void) {
    check_workers();
    check_release();
    check_quotas();
    return 0;
}
