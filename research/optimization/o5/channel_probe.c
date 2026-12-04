/* Datatypes mirror scalar U64, RegionVec and an affine 32-word record. Only
   the released R15 providers perform channel operations, storage and drops. */
#define _POSIX_C_SOURCE 200809L
#include "primitives.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t W;
typedef struct Channel Channel;
typedef _Atomic(Channel *) Port;
typedef struct Guard Guard;
typedef _Atomic(Guard *) Mutex;
extern W aura_exec_channel_open(Port *,size_t,size_t);
extern W aura_exec_channel_send(Port *,void *,int);
extern W aura_exec_channel_receive(Port *,void *);
extern W aura_exec_channel_close(Port *,int);
extern void aura_exec_channel_destroy(Port *);
extern W aura_exec_guard_begin(Mutex *,int);
extern W aura_exec_guard_end(Mutex *);
extern void aura_exec_guard_destroy(Mutex *);
extern void aura_exec_owner_start(void);
extern void *aura_exec_resource_acquire(W,int);
extern W aura_exec_resource_ticket(void *),aura_exec_resource_id(void *);
extern W aura_exec_resource_release(void *,int),aura_exec_resource_stat(int);
extern W aura_region_vec_reserve(void *,W,W),aura_region_finished(void);
extern void aura_region_vec_finish(void *,W);

enum { ITEMS=192, CAPACITY=8, VEC_WORDS=32 };
enum { OK,FULL,CLOSED,EMPTY,UNAVAILABLE,BUSY,MISUSE,PENDING };
enum Shape { SCALAR,VECTOR,WIDE };
typedef struct { W *base; W length,capacity; } Vec;
typedef struct { W data[31]; void *owner; } Record;
typedef union { W scalar; Vec vec; Record record; } Message;
_Static_assert(sizeof(Vec)==24 && sizeof(Record)==256,"R15 representation");
static Message inputs[ITEMS],outputs[ITEMS];
static W *bases[ITEMS], generations[ITEMS];
static enum Shape shape;
static size_t width;
static Port port;
static Mutex mutex;
static pthread_barrier_t barrier;

typedef struct { W begin,end,retries; Sample sample; } Lane;
static Lane sent,received;
static void meet(void) {
    int r=pthread_barrier_wait(&barrier);
    assert(r==0 || r==PTHREAD_BARRIER_SERIAL_THREAD);
}
static void fill(size_t i) {
    Message *m=&inputs[i];
    if (shape==SCALAR) m->scalar=7*i+3;
    else if (shape==VECTOR) {
        assert(aura_region_vec_reserve(&m->vec,8,VEC_WORDS)==1);
        m->vec.length=VEC_WORDS;
        bases[i]=m->vec.base;
        for (W j=0;j<VEC_WORDS;j++) m->vec.base[j]=i*VEC_WORDS+j;
    } else {
        for (W j=0;j<31;j++) m->record.data[j]=i*31+j;
        m->record.owner=aura_exec_resource_acquire(i+1,i==ITEMS-1);
        assert(m->record.owner);
        generations[i]=aura_exec_resource_ticket(&m->record.owner);
    }
}
static void operation(size_t i,int sending) {
    Lane *lane=sending ? &sent : &received;
    enum Phase which=sending ? SEND : RECEIVE;
    for (;;) {
        phase=which;
        W status=sending ? aura_exec_channel_send(&port,&inputs[i],shape!=SCALAR) :
                           aura_exec_channel_receive(&port,&outputs[i]);
        phase=IDLE;
        if (status==OK) return;
        assert(status==(sending ? FULL : EMPTY));
        ++lane->retries;
        sched_yield();
    }
}
static void *stream(void *ptr) {
    Lane *lane=ptr;
    int sending=lane==&sent;
    meet();
    lane->begin=stamp();
    for (size_t i=0;i<ITEMS;i++) operation(i,sending);
    lane->end=stamp();
    lane->sample=metrics[sending ? SEND : RECEIVE];
    return NULL;
}
static void check_transfer(size_t i) {
    Message *dst=&outputs[i];
    Message zero={0};
    if (shape==SCALAR) {
        assert(dst->scalar==7*i+3 && inputs[i].scalar==dst->scalar);
    } else {
        assert(!memcmp(&inputs[i],&zero,width));
        if (shape==VECTOR) {
            assert(dst->vec.base==bases[i] && dst->vec.length==VEC_WORDS && dst->vec.capacity==VEC_WORDS);
            for (W j=0;j<VEC_WORDS;j++) assert(dst->vec.base[j]==i*VEC_WORDS+j);
        } else {
            assert(aura_exec_resource_id(&dst->record.owner)==i+1);
            assert(aura_exec_resource_ticket(&dst->record.owner)==generations[i]);
            for (W j=0;j<31;j++) assert(dst->record.data[j]==i*31+j);
        }
    }
}
static void print_metric(const char *name,Sample m) {
    printf(",\"%s\":{\"locks\":%lu,\"waitNs\":%lu,\"holdNs\":%lu,\"copies\":%lu,\"copiedBytes\":%lu,"
           "\"copyNs\":%lu,\"clears\":%lu,\"clearedBytes\":%lu,\"clearNs\":%lu}",
           name,m.locks,m.wait_ns,m.hold_ns,m.copy_calls,m.copy_bytes,m.copy_ns,
           m.clear_calls,m.clear_bytes,m.clear_ns);
}

static void sample(int parallel) {
    memset(inputs,0,sizeof inputs); memset(outputs,0,sizeof outputs);
    memset(metrics,0,sizeof metrics);
    sent=(Lane){0}; received=(Lane){0};
    W released=aura_exec_resource_stat(2),pendings=0;
    assert(aura_exec_channel_open(&port,CAPACITY,width)==OK);
    for (size_t i=0;i<ITEMS;i++) fill(i);
    if (parallel) {
        pthread_t threads[2];
        assert(!pthread_barrier_init(&barrier,NULL,2));
        assert(!pthread_create(&threads[0],NULL,stream,&sent));
        assert(!pthread_create(&threads[1],NULL,stream,&received));
        for (size_t i=0;i<2;i++) assert(!pthread_join(threads[i],NULL));
        assert(!pthread_barrier_destroy(&barrier));
    } else {
        sent.begin=received.begin=stamp();
        for (size_t i=0;i<ITEMS;i++) { operation(i,1); operation(i,0); }
        received.end=sent.end=stamp();
        sent.sample=metrics[SEND]; received.sample=metrics[RECEIVE];
    }
    for (size_t i=0;i<ITEMS;i++) check_transfer(i);
    W cleanup=stamp();
    for (size_t i=0;i<ITEMS;i++) {
        if (shape==VECTOR) aura_region_vec_finish(&outputs[i].vec,8);
        if (shape==WIDE) {
            void **slot=&outputs[i].record.owner;
            W outcome=aura_exec_resource_release(slot,0);
            if (i==ITEMS-1) {
                assert(outcome==PENDING && aura_exec_resource_ticket(slot)==generations[i]);
                pendings++;
                outcome=aura_exec_resource_release(slot,2);
            }
            assert(outcome==OK && !*slot);
        }
    }
    cleanup=stamp()-cleanup;
    assert(aura_region_finished()==0 && !aura_exec_resource_stat(0));
    W drops=aura_exec_resource_stat(2)-released;
    assert(drops==(shape==WIDE ? ITEMS : 0));
    W before_close=stamp();
    phase=CLOSE_PORT;
    assert(aura_exec_channel_close(&port,0)==OK);
    W after_close=stamp();
    assert(aura_exec_channel_close(&port,1)==OK);
    phase=IDLE;
    W after_finish=stamp();
    aura_exec_channel_destroy(&port);
    W after_destroy=stamp();
    W first=sent.begin<received.begin ? sent.begin : received.begin;
    W last=sent.end>received.end ? sent.end : received.end;
    printf("{\"items\":%d,\"width\":%zu,\"wallNs\":%lu,\"full\":%lu,\"empty\":%lu,"
           "\"dropPhaseNs\":%lu,\"ownerReleases\":%lu,\"vecFinishes\":%d,\"pendingRetries\":%lu,"
           "\"closeNs\":%lu,\"finishNs\":%lu,\"destroyNs\":%lu",
           ITEMS,width,last-first,sent.retries,received.retries,cleanup,drops,shape==VECTOR ? ITEMS : 0,pendings,
           after_close-before_close,after_finish-after_close,after_destroy-after_finish);
    print_metric("send",sent.sample); print_metric("receive",received.sample);
    print_metric("close",metrics[CLOSE_PORT]);
    puts("}");
}

static void refusal_controls(void) {
    Port local=NULL;
    Vec a={0},b={0},out={0};
    assert(aura_region_vec_reserve(&a,sizeof(W),1) && aura_region_vec_reserve(&b,sizeof(W),1));
    a.base[0]=83; b.base[0]=95; a.length=b.length=1;
    W *a_base=a.base,*b_base=b.base;
    assert(aura_exec_channel_open(&local,1,sizeof a)==OK);
    W empty=aura_exec_channel_receive(&local,&out);
    assert(empty==EMPTY && !out.base && !out.length && !out.capacity);
    assert(aura_exec_channel_send(&local,&a,1)==OK && !a.base && !a.length && !a.capacity);
    W full=aura_exec_channel_send(&local,&b,1);
    assert(full==FULL && b.base==b_base && b.length==1 && b.capacity==1 && b.base[0]==95);
    assert(aura_exec_channel_close(&local,0)==OK);
    W busy=aura_exec_channel_close(&local,1);
    W closed_send=aura_exec_channel_send(&local,&b,1);
    assert(busy==BUSY && closed_send==CLOSED && b.base==b_base && b.length==1 && b.capacity==1);
    assert(aura_exec_channel_receive(&local,&out)==OK && out.base==a_base && out.base[0]==83);
    W closed_recv=aura_exec_channel_receive(&local,&out);
    assert(closed_recv==CLOSED && out.base==a_base && out.length==1 && out.capacity==1);
    assert(aura_exec_channel_close(&local,1)==OK);
    aura_exec_channel_destroy(&local);
    aura_region_vec_finish(&out,sizeof(W)); aura_region_vec_finish(&b,sizeof(W));
    assert(aura_region_finished()==0);
    printf("{\"empty\":%lu,\"full\":%lu,\"finishWhileQueued\":%lu,\"closedSend\":%lu,\"closedReceive\":%lu}\n",
           empty,full,busy,closed_send,closed_recv);
}
static W counter;
static void *guarded(void *ptr) {
    Lane *lane=ptr;
    meet();
    phase=GUARD;
    lane->begin=stamp();
    for (int i=0;i<1024;i++) {
        assert(aura_exec_guard_begin(&mutex,0)==OK);
        counter++;
        assert(aura_exec_guard_end(&mutex)==OK);
    }
    lane->end=stamp(); lane->sample=metrics[GUARD];
    phase=IDLE;
    return NULL;
}
static void guards(void) {
    Lane lanes[2]={0}; pthread_t threads[2];
    counter=0;
    assert(!pthread_barrier_init(&barrier,NULL,2));
    for (size_t i=0;i<2;i++) assert(!pthread_create(&threads[i],NULL,guarded,&lanes[i]));
    for (size_t i=0;i<2;i++) assert(!pthread_join(threads[i],NULL));
    assert(counter==2048 && !pthread_barrier_destroy(&barrier));
    assert(aura_exec_guard_begin(&mutex,2)==OK && aura_exec_guard_end(&mutex)==OK);
    aura_exec_guard_destroy(&mutex);
    W first=lanes[0].begin<lanes[1].begin ? lanes[0].begin : lanes[1].begin;
    W last=lanes[0].end>lanes[1].end ? lanes[0].end : lanes[1].end;
    printf("{\"increments\":%lu,\"wallNs\":%lu",counter,last-first);
    print_metric("lane0",lanes[0].sample); print_metric("lane1",lanes[1].sample);
    puts("}");
}
int main(int argc,char **argv) {
    assert(argc==4);
    shape=strtoul(argv[1],NULL,10);
    int parallel=atoi(argv[2]), repeat=atoi(argv[3]);
    assert(shape<=WIDE && repeat>0);
    width=shape==SCALAR ? sizeof(W) : shape==VECTOR ? sizeof(Vec) : sizeof(Record);
    aura_exec_owner_start();
    refusal_controls();
    for (int i=0;i<repeat;i++) sample(parallel);
    guards();
    return 0;
}
