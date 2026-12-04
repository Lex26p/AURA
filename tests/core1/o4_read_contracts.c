/* Calls use the shipped ABI. Only record_shape constructs states that CJ1 cannot express. */
#define _XOPEN_SOURCE 700
#include "../../runtime/concurrency.c"
#include <assert.h>
#include <stdio.h>

typedef struct { Word value, status, reason, right; } Reply;

static Reply request(Word op, Word a, Word b, Word c, Word d) {
    Word value=aura_r6_safe_r5(op,a,b,c,d,0);
    return (Reply){value, aura_r6_safe_r5(R5_STATUS,0,0,0,0,0),
                   aura_r6_safe_r5(R5_DIAGNOSTIC,0,0,0,0,0), aura_r6_safe_r5(R5_RIGHT,0,0,0,0,0)};
}

static Word ok(Word op, Word a, Word b, Word c, Word d) {
    Reply r=request(op,a,b,c,d);
    assert(r.status==R5_OK && r.reason==R5_REASON_NONE && !r.right);
    return r.value;
}

static void record(const char *label, Reply r, Word value, Word status, Word reason) {
    assert(r.value==value && r.status==status && r.reason==reason && !r.right);
    printf("%s %u %u %u %u\n",label,r.value,r.status,r.reason,r.right);
}

static Word task(Word op, Word a, Word b, Word c, Word d) {
    Word v=aura_r6(op,a,b,c,d,0);
    assert(aura_r6(C_STATUS,0,0,0,0,0)==C_OK);
    return v;
}

enum Shape { VALID, ORIGIN, WIDTH, LENGTH, BYTES, PENDING };
static void record_shape(Word owner, enum Shape shape) {
    /* Private inert metadata only. Re-establish the known fixture layout while
       locked. The block address and contents always remain the original ones. */
    pthread_mutex_lock(&registry_lock);
    int found=0;
    EACH_RECORD(Buffer,b,buffers) if (b->owner==owner) {
        assert(b->capacity==3);
        b->origin=shape==ORIGIN ? 0 : (uintptr_t)b;
        b->width=shape==WIDTH ? 2 : 4;
        b->length=shape==LENGTH ? 4 : 3;
        b->block.bytes=shape==BYTES ? 8 : b->width*b->capacity;
        b->pending=shape==PENDING;
        ++found;
    }
    assert(found==1);
    pthread_mutex_unlock(&registry_lock);
}

static void scalar_reads(Word provider) {
    Word u8=ok(R5_NEW,provider,1,3,1);
    ok(R5_PUSH,u8,0,0,0); ok(R5_PUSH,u8,127,0,0); ok(R5_PUSH,u8,255,0,0);
    record("u8-first",request(R5_READ,u8,0,0,0),0,R5_OK,0);
    record("u8-middle",request(R5_READ,u8,1,0,0),127,R5_OK,0);
    record("u8-last",request(R5_READ,u8,2,0,0),255,R5_OK,0);
    ok(R5_FREE,u8,provider,0,0);
    record("after-free",request(R5_READ,u8,0,0,0),0,R5_STALE_RESOURCE,0);
    Word w=ok(R5_NEW,provider,4,3,4);
    assert(w!=u8);
    ok(R5_PUSH,w,0,0,0); ok(R5_PUSH,w,80001u,0,0); ok(R5_PUSH,w,UINT32_MAX,0,0);
    record("fresh-allocation",request(R5_READ,w,0,0,0),0,R5_OK,0);
    record("old-id-after-reuse",request(R5_READ,u8,0,0,0),0,R5_STALE_RESOURCE,0);
    record("u32-middle",request(R5_READ,w,1,0,0),80001u,R5_OK,0);
    record("u32-last",request(R5_READ,w,2,0,0),UINT32_MAX,R5_OK,0);
    record("u32-repeated",request(R5_READ,w,2,0,0),UINT32_MAX,R5_OK,0);
    record("unissued-id",request(R5_READ,UINT32_MAX,0,0,0),0,R5_STALE_RESOURCE,0);
    record("null-id",request(R5_READ,0,0,0,0),0,R5_STALE_RESOURCE,0);
    record("bounds",request(R5_READ,w,3,0,0),0,R5_BOUNDS,0);
    const char *names[]={"","wrong-origin","wrong-width","length-over-capacity","storage-size","pending"};
    for (enum Shape s=ORIGIN; s<=PENDING; ++s) {
        record_shape(w,s);
        /* The invalid record or quarantine takes precedence over Bounds. */
        record(names[s],request(R5_READ,w,3,0,0),0,R5_PROVIDER_REFUSED,s==PENDING ? 0 : R5_INVALID_RECORD);
        record_shape(w,VALID);
        if (s==ORIGIN) record("zero-clears-invalid-record",request(R5_READ,w,0,0,0),0,R5_OK,0);
    }
    Word other=ok(R5_HEAP,0,0,0,0);
    record("wrong-provider-free",request(R5_FREE,w,other,0,0),0,R5_WRONG_PROVIDER,0);
    record("read-after-refusal",request(R5_READ,w,0,0,0),0,R5_OK,0);
    Word loan=ok(R5_BORROW,w,1,2,1);
    record("mut-loan-overlap",request(R5_READ,w,1,0,0),0,R5_BORROW_CONFLICT,0);
    record("mut-loan-disjoint",request(R5_READ,w,2,0,0),UINT32_MAX,R5_OK,0);
    Reply split_result=request(R5_SPLIT,loan,1,0,0);
    assert(split_result.status==R5_OK && split_result.value && split_result.right);
    record("zero-clears-split-right",request(R5_READ,w,0,0,0),0,R5_OK,0);
    ok(R5_END,split_result.value,0,0,0);
    ok(R5_END,split_result.right,0,0,0);
    ok(R5_END,loan,0,0,0);
    Word moved=ok(R5_MOVE,w,0,0,0);
    assert(moved!=w);
    record("before-move-id",request(R5_READ,w,0,0,0),0,R5_STALE_RESOURCE,0);
    record("after-move-read",request(R5_READ,moved,0,0,0),0,R5_OK,0);
    ok(R5_FREE,moved,provider,0,0); ok(R5_CLOSE,other,0,0,0);
}

enum Callback { FIRST=1, SECOND, TAKE };
static pthread_barrier_t shared_start, rendezvous;
static Reply reads[2], denied, after_completion, before_return;
static Word captured;
static void meet(pthread_barrier_t *barrier) {
    int rc=pthread_barrier_wait(barrier);
    assert(!rc || rc==PTHREAD_BARRIER_SERIAL_THREAD);
}

Word aura_r6_step(Word fn, Word frame) {
    Word owner=task(C_ARGUMENT,frame,0,0,0);
    if (fn==TAKE) {
        captured=owner;
        meet(&rendezvous);
        meet(&rendezvous);
        before_return=request(R5_READ,owner,0,0,0);
        return task(C_COMPLETE,frame,owner,C_BUF32,0);
    }
    assert(fn==FIRST || fn==SECOND);
    meet(&shared_start);
    reads[fn-FIRST]=request(R5_READ,owner,0,0,0);
    if (fn==FIRST) {
        denied=request(R5_WRITE,owner,0,12,0);
        return task(C_COMPLETE,frame,reads[0].value,C_U32,0);
    }
    meet(&rendezvous); /* Parent has observed FIRST completing. */
    after_completion=request(R5_READ,owner,0,0,0);
    return task(C_SUSPEND,frame,1,0,0);
}

static void worker_reads(Word provider) {
    assert(!pthread_barrier_init(&shared_start,NULL,2));
    assert(!pthread_barrier_init(&rendezvous,NULL,2));
    Word b=ok(R5_NEW,provider,4,1,4);
    ok(R5_PUSH,b,70001,0,0);
    Word group=task(C_GROUP,2,0,0,0);
    Word a=task(C_SPAWN,group,FIRST,C_SHARED32,b);
    Word t=task(C_SPAWN,group,SECOND,C_SHARED32,b);
    assert(task(C_AWAIT,a,0,0,0)==1);
    assert(task(C_TASK_STATE,a,0,0,0)==C_DONE);
    assert(task(C_PEAK,0,0,0,0)==2);
    meet(&rendezvous);
    while (task(C_TASK_STATE,t,0,0,0)!=C_WAITING) sched_yield();
    record("parent-before-cancel",request(R5_READ,b,0,0,0),70001,R5_OK,0);
    assert(task(C_CANCEL,t,0,0,0));
    assert(!aura_r6(C_AWAIT,t,0,0,0,0));
    assert(aura_r6(C_STATUS,0,0,0,0,0)==C_CANCELLED);
    record("free-before-join",request(R5_FREE,b,provider,0,0),0,R5_BORROW_CONFLICT,0);
    assert(task(C_JOIN,group,0,0,0)==2);
    record("first-worker-read",reads[0],70001,R5_OK,0);
    record("second-worker-read",reads[1],70001,R5_OK,0);
    record("read-after-other-done",after_completion,70001,R5_OK,0);
    record("read-loan-denies-write",denied,0,R5_BORROW_CONFLICT,0);
    record("free-after-join",request(R5_FREE,b,provider,0,0),1,R5_OK,0);
    task(C_GROUP_DROP,group,0,0,0);
    b=ok(R5_NEW,provider,4,1,4);
    ok(R5_PUSH,b,70002,0,0);
    group=task(C_GROUP,1,0,0,0);
    t=task(C_SPAWN,group,TAKE,C_BUF32,b);
    meet(&rendezvous);
    assert(captured!=b);
    record("wrong-custody-live-id",request(R5_READ,captured,0,0,0),0,R5_STALE_RESOURCE,0);
    meet(&rendezvous);
    assert(task(C_JOIN,group,0,0,0)==1);
    Word back=task(C_RESULT,t,0,0,0);
    assert(back!=b && back!=captured);
    record("worker-after-handoff",before_return,70002,R5_OK,0);
    record("previous-custodian",request(R5_READ,captured,0,0,0),0,R5_STALE_RESOURCE,0);
    record("returned-to-parent",request(R5_READ,back,0,0,0),70002,R5_OK,0);
    ok(R5_FREE,back,provider,0,0);
    task(C_GROUP_DROP,group,0,0,0);
    task(C_SHUTDOWN,0,0,0,0);
    assert(!pthread_barrier_destroy(&rendezvous));
    assert(!pthread_barrier_destroy(&shared_start));
}

int main(void) {
    Word provider=ok(R5_HEAP,0,0,0,0);
    scalar_reads(provider);
    worker_reads(provider);
    record("provider-usage",request(R5_USAGE,provider,0,0,0),0,R5_OK,0);
    record("close-provider",request(R5_CLOSE,provider,0,0,0),1,R5_OK,0);
    return 0;
}
