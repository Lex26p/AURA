#define _POSIX_C_SOURCE 200809L
#include "../../runtime/concurrency.h"
#include "../../runtime/allocation.h"
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef uint32_t W;
#define CHECK(expr) do { if (!(expr)) { fprintf(stderr,"line %d: %s\n",__LINE__,#expr); exit(1); } } while(0)
static W six(W want,W op,W a,W b,W c,W d,W e) {
    W value=aura_r6(op,a,b,c,d,e);
    W tag=aura_r6(C_STATUS,0,0,0,0,0);
    if (tag!=want) { fprintf(stderr,"op %u expected %u got %u\n",op,want,tag); exit(1); }
    return value;
}
static W r5(W want,W op,W a,W b,W c,W d) {
    W value=aura_r6_safe_r5(op,a,b,c,d,0);
    CHECK(aura_r6_safe_r5(R5_STATUS,0,0,0,0,0)==want);
    return value;
}
#define OK(op,a,b,c,d,e) six(C_OK,op,a,b,c,d,e)
static W spawn_task(W g,W fn,W kind,W value) { return OK(C_SPAWN,g,fn,kind,value,0); }
static W extra(void) { return aura_r6(C_EXTRA,0,0,0,0,0); }
static W tag6(void) { return aura_r6(C_STATUS,0,0,0,0,0); }
static W tag5(void) { return aura_r6_safe_r5(R5_STATUS,0,0,0,0,0); }
static void negative(W number,W group,W task,W resource,W status) {
    printf("negative %u %u %u %u %u\n",number,group,task,resource,status);
}
static W result(W task,W tag) { return six(tag,C_RESULT,task,0,0,0,0); }
static void success(W frame,W value,W kind) { CHECK(OK(C_COMPLETE,frame,value,kind,0,0)); }
static pthread_mutex_t test_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t test_event=PTHREAD_COND_INITIALIZER;
static W arrivals, running, release_worker;
static pthread_t identities[2];
static void wait_test(W *word,W minimum) {
    struct timespec deadline;
    CHECK(!clock_gettime(CLOCK_REALTIME,&deadline));
    deadline.tv_sec+=8;
    while (*word<minimum) CHECK(!pthread_cond_timedwait(&test_event,&test_lock,&deadline));
}
static void wait_parked(W task) {
    struct timespec nap={0,1000000};
    for (int i=0;i<5000;++i) {
        if (OK(C_TASK_STATE,task,0,0,0,0)==C_WAITING) return;
        nanosleep(&nap,NULL);
    }
    CHECK(0 && "event continuation did not suspend");
}

enum { PARALLEL=1, ADD, ERROR, ASYNC, OWNED, SHARED, HOLD, SEND_AND_PARK, PROTECTED, BAD, SUM, DROP_MESSAGE };
W aura_r6_step(W fn,W frame) {
    W arg=OK(C_ARGUMENT,frame,0,0,0,0), tag=extra();
    switch(fn) {
    case PARALLEL:
        pthread_mutex_lock(&test_lock);
        CHECK(arrivals<2);
        identities[arrivals++]=pthread_self();
        pthread_cond_broadcast(&test_event);
        wait_test(&arrivals,2);
        pthread_mutex_unlock(&test_lock);
        success(frame,arg+1,C_U32);
        break;
    case ADD: success(frame,arg+3,C_U32); break;
    case ERROR: CHECK(OK(C_FAIL,frame,arg,0,0,0)); break;
    case ASYNC:
        if (!OK(C_PC,frame,0,0,0,0)) {
            CHECK(OK(C_STORE,frame,3,arg+10,0,0));
            CHECK(OK(C_SUSPEND,frame,1,0,0,0));
        } else success(frame,OK(C_LOAD,frame,3,0,0,0)+1,C_U32);
        break;
    case OWNED:
        CHECK(r5(R5_OK,R5_WRITE,arg,0,70001,0));
        success(frame,arg,C_BUF32);
        break;
    case SHARED:
        r5(R5_BORROW_CONFLICT,R5_WRITE,arg,0,1,0);
        success(frame,r5(R5_OK,R5_READ,arg,0,0,0),C_U32);
        break;
    case HOLD: {
        W p=r5(R5_OK,R5_HEAP,0,0,0,0), b=r5(R5_OK,R5_NEW,p,1,2,1);
        CHECK(r5(R5_OK,R5_PUSH,b,8,0,0));
        pthread_mutex_lock(&test_lock);
        running=1;
        pthread_cond_broadcast(&test_event);
        wait_test(&release_worker,1);
        pthread_mutex_unlock(&test_lock);
        CHECK(OK(C_CHECK,frame,0,0,0,0));
        /* Cancellation acknowledged only after returning from user code. */
        break;
    }
    case SEND_AND_PARK: {
        W b=OK(C_RECEIVE,arg,0,0,0,0);
        CHECK(OK(C_SEND,arg,b,0,0,0));
        r5(R5_STALE_RESOURCE,R5_READ,b,0,0,0);
        CHECK(OK(C_SUSPEND,frame,1,0,0,0));
        break;
    }
    case DROP_MESSAGE: {
        W owner=OK(C_RECEIVE,arg,0,0,0,0);
        W loan=r5(R5_OK,R5_BORROW,owner,0,1,0);
        six(C_BORROW_CONFLICT,C_RELEASE_BUF,owner,0,0,0,0);
        CHECK(extra()==R5_BORROW_CONFLICT);
        r5(R5_OK,R5_END,loan,0,0,0);
        OK(C_RELEASE_BUF,owner,0,0,0,0); CHECK(extra()==R5_OK);
        six(C_WRONG_TYPE,C_RELEASE_BUF,owner,0,0,0,0);
        CHECK(extra()==R5_STALE_RESOURCE);
        success(frame,1,C_U8);
        break;
    }
    case PROTECTED:
        CHECK(OK(C_LOCK,arg,0,0,0,0));
        six(C_MUTEX_MISUSE,C_LOCK,arg,0,0,0,0);
        CHECK(OK(C_SET,arg,OK(C_GET,arg,0,0,0,0)+1,0,0,0));
        CHECK(OK(C_UNLOCK,arg,0,0,0,0));
        success(frame,1,C_U8);
        break;
    case BAD: break; /* Returning with no terminal/suspend action violates the ABI. */
    case SUM: CHECK(OK(C_COMPLETE,frame,arg,C_SUM,tag,0)); break;
    default: CHECK(0 && "unknown callback in test");
    }
    return 0;
}

static void schedule(void) {
    CHECK(setenv("AURA_WORKERS","2",1)==0);
    W g=OK(C_GROUP,5,0,0,0,0);
    W first=spawn_task(g,PARALLEL,C_U32,21), second=spawn_task(g,PARALLEL,C_U32,31);
    W err1=spawn_task(g,ERROR,C_U32,17), err2=spawn_task(g,ERROR,C_U32,29);
    W bad=spawn_task(g,BAD,C_U32,0);
    CHECK(OK(C_JOIN,g,0,0,0,0)==5);
    CHECK(OK(C_WORKERS,0,0,0,0,0)==2 && OK(C_PEAK,0,0,0,0,0)==2);
    CHECK(!pthread_equal(identities[0],identities[1]));
    CHECK(OK(C_RESULT_AT,g,0,0,0,0)==first && OK(C_RESULT_AT,g,1,0,0,0)==second);
    CHECK(result(first,C_OK)==22 && result(second,C_OK)==32);
    result(err1,C_TASK_ERROR); CHECK(extra()==17);
    result(err2,C_TASK_ERROR); CHECK(extra()==29);
    result(bad,C_RUNTIME_VIOLATION); negative(18,g,bad,0,tag6());
    CHECK(OK(C_GROUP_DROP,g,0,0,0,0));
    CHECK(OK(C_SHUTDOWN,0,0,0,0,0));
    puts("two simultaneous Linux pthreads, stable order, individual errors, missing terminal action: OK");
}
static void event_order(void) {
    CHECK(setenv("AURA_WORKERS","1",1)==0);
    W g=OK(C_GROUP,2,0,0,0,0), first=spawn_task(g,ASYNC,C_U32,40);
    wait_parked(first);
    W second=spawn_task(g,ADD,C_U32,2);
    CHECK(OK(C_AWAIT,second,0,0,0,0) && result(second,C_OK)==5);
    CHECK(OK(C_TASK_STATE,first,0,0,0,0)==C_WAITING);
    CHECK(OK(C_SIGNAL,first,0,0,0,0));
    CHECK(OK(C_JOIN,g,0,0,0,0)==2 && result(first,C_OK)==51);
    CHECK(OK(C_RESULT_AT,g,0,0,0,0)==first && OK(C_RESULT_AT,g,1,0,0,0)==second);
    CHECK(OK(C_GROUP_DROP,g,0,0,0,0));
    puts("parked frame releases sole worker, later task completes first, signal resumes saved word: OK");
}
static W make_buf(W p,W val) {
    W b=r5(R5_OK,R5_NEW,p,4,1,4);
    CHECK(r5(R5_OK,R5_PUSH,b,val,0,0));
    return b;
}
static void loans(void) {
    W p=r5(R5_OK,R5_POOL,2,16,0,0), b=make_buf(p,11);
    W g=OK(C_GROUP,0,0,0,0,0);
    six(C_REGISTRATION_FAILED,C_SPAWN,g,OWNED,C_BUF32,b,0);
    negative(7,g,0,b,tag6());
    CHECK(r5(R5_OK,R5_READ,b,0,0,0)==11);
    negative(8,g,0,b,tag5());
    OK(C_JOIN,g,0,0,0,0); OK(C_GROUP_DROP,g,0,0,0,0);
    g=OK(C_GROUP,2,0,0,0,0);
    W a=spawn_task(g,SHARED,C_SHARED32,b), other=spawn_task(g,SHARED,C_SHARED32,b);
    OK(C_AWAIT,a,0,0,0,0); /* individual await keeps group freeze */
    r5(R5_BORROW_CONFLICT,R5_RESIZE,b,2,0,0);
    W channel=OK(C_CHANNEL,C_BUF32,1,0,0,0);
    six(C_BORROW_CONFLICT,C_SEND,channel,b,0,0,0);
    OK(C_DESTROY,channel,0,0,0,0);
    CHECK(OK(C_JOIN,g,0,0,0,0)==2 && result(a,C_OK)==11 && result(other,C_OK)==11);
    OK(C_GROUP_DROP,g,0,0,0,0);
    g=OK(C_GROUP,1,0,0,0,0);
    W moved=spawn_task(g,OWNED,C_BUF32,b);
    r5(R5_STALE_RESOURCE,R5_LEN,b,0,0,0);
    CHECK(OK(C_JOIN,g,0,0,0,0)==1 && OK(C_INSPECT,moved,0,0,0,0));
    W received=result(moved,C_OK);
    CHECK(received!=b && r5(R5_OK,R5_READ,received,0,0,0)==70001);
    result(moved,C_ALREADY_TAKEN);
    CHECK(r5(R5_OK,R5_FREE,received,p,0,0));
    OK(C_GROUP_DROP,g,0,0,0,0); CHECK(r5(R5_OK,R5_CLOSE,p,0,0,0));
    puts("failed spawn preserves Buf, shared rights last to join, fresh owner on return: OK");
}
static void cancellation(void) {
    W p=r5(R5_OK,R5_HEAP,0,0,0,0), b=make_buf(p,72);
    W token_before=r5(R5_OK,R5_IDENTITY,b,0,0,0);
    W g=OK(C_GROUP,1,0,0,0,0), t=spawn_task(g,HOLD,C_BUF32,b);
    pthread_mutex_lock(&test_lock); wait_test(&running,1); pthread_mutex_unlock(&test_lock);
    OK(C_CANCEL,t,0,0,0,0);
    CHECK(OK(C_TASK_STATE,t,0,0,0,0)==C_RUNNING);
    CHECK(r5(R5_OK,R5_PROBE,p,token_before,0,0)==1);
    six(C_PENDING,C_RESULT,t,0,0,0,0);
    negative(9,g,t,token_before,tag6());
    pthread_mutex_lock(&test_lock);
    release_worker=1; pthread_cond_broadcast(&test_event); pthread_mutex_unlock(&test_lock);
    OK(C_JOIN,g,0,0,0,0); result(t,C_CANCELLED);
    OK(C_CANCEL,t,0,0,0,0); result(t,C_CANCELLED);
    r5(R5_STALE_RESOURCE,R5_PROBE,p,token_before,0,0);
    r5(R5_STALE_RESOURCE,R5_FREE,b,p,0,0);
    negative(16,g,t,token_before,tag5());
    CHECK(r5(R5_OK,R5_USAGE,p,0,0,0)==0);
    OK(C_GROUP_DROP,g,0,0,0,0); r5(R5_OK,R5_CLOSE,p,0,0,0);
    puts("cancel requested before child returns; capture remains live until cleanup acknowledgement: OK");
}
static void queues(void) {
    W s=OK(C_CHANNEL,C_SUM,2,0,0,0);
    six(C_EMPTY,C_RECEIVE,s,0,0,0,0);
    OK(C_SEND,s,123,3,0,0); OK(C_SEND,s,456,9,0,0);
    six(C_FULL,C_SEND,s,99,42,0,0); OK(C_CLOSE,s,0,0,0,0);
    six(C_CLOSED,C_SEND,s,9,9,0,0);
    CHECK(OK(C_RECEIVE,s,0,0,0,0)==123 && extra()==3);
    CHECK(OK(C_RECEIVE,s,0,0,0,0)==456 && extra()==9);
    six(C_CLOSED,C_RECEIVE,s,0,0,0,0); OK(C_DESTROY,s,0,0,0,0);
    W p=r5(R5_OK,R5_HEAP,0,0,0,0), b=make_buf(p,12), other=make_buf(p,77);
    W port=OK(C_CHANNEL,C_BUF32,1,0,0,0);
    OK(C_SEND,port,b,0,0,0); r5(R5_STALE_RESOURCE,R5_LEN,b,0,0,0);
    six(C_FULL,C_SEND,port,other,0,0,0);
    negative(12,0,0,port,tag6());
    CHECK(r5(R5_OK,R5_READ,other,0,0,0)==77);
    W g=OK(C_GROUP,1,0,0,0,0), t=spawn_task(g,SEND_AND_PARK,C_PORT,port);
    wait_parked(t);
    OK(C_CANCEL,t,0,0,0,0); OK(C_JOIN,g,0,0,0,0);
    result(t,C_CANCELLED); OK(C_GROUP_DROP,g,0,0,0,0);
    OK(C_CLOSE,port,0,0,0,0);
    six(C_CLOSED,C_SEND,port,other,0,0,0);
    negative(13,0,0,port,tag6());
    CHECK(r5(R5_OK,R5_READ,other,0,0,0)==77);
    W received=OK(C_RECEIVE,port,0,0,0,0);
    CHECK(r5(R5_OK,R5_READ,received,0,0,0)==12);
    r5(R5_OK,R5_FREE,received,p,0,0); OK(C_DESTROY,port,0,0,0,0);
    port=OK(C_CHANNEL,C_BUF32,1,0,0,0);
    OK(C_SEND,port,other,0,0,0);
    g=OK(C_GROUP,1,0,0,0,0); t=spawn_task(g,DROP_MESSAGE,C_PORT,port);
    OK(C_JOIN,g,0,0,0,0); CHECK(result(t,C_OK)==1); OK(C_GROUP_DROP,g,0,0,0,0);
    OK(C_SEND,port,make_buf(p,19),0,0,0); OK(C_DESTROY,port,0,0,0,0);
    CHECK(r5(R5_OK,R5_USAGE,p,0,0,0)==0); r5(R5_OK,R5_CLOSE,p,0,0,0);
    puts("bounded FIFO, Full/Closed retain sender, accepted Buf survives sender cancellation, drain and destroy: OK");
}
static void cells(void) {
    W cell=OK(C_MUTEX,7,0,0,0,0);
    six(C_MUTEX_MISUSE,C_GET,cell,0,0,0,0);
    six(C_MUTEX_MISUSE,C_UNLOCK,cell,0,0,0,0);
    W g=OK(C_GROUP,3,0,0,0,0);
    spawn_task(g,PROTECTED,C_LOCKED,cell); spawn_task(g,PROTECTED,C_LOCKED,cell);
    W sum=OK(C_SPAWN,g,SUM,C_SUM,0xffffffffu,8);
    six(C_MUTEX_MISUSE,C_MUTEX_DROP,cell,0,0,0,0);
    OK(C_JOIN,g,0,0,0,0);
    CHECK(result(sum,C_OK)==0xffffffffu && extra()==8);
    OK(C_LOCK,cell,0,0,0,0);
    CHECK(OK(C_GET,cell,0,0,0,0)==9);
    OK(C_UNLOCK,cell,0,0,0,0); OK(C_GROUP_DROP,g,0,0,0,0);
    OK(C_MUTEX_DROP,cell,0,0,0,0);
    puts("protected U32 lock ownership and sum capture carrying distinct tag and full U32 payload: OK");
}
int main(void) {
    schedule(); event_order(); loans(); cancellation(); queues(); cells();
    CHECK(OK(C_SHUTDOWN,0,0,0,0,0));
    return 0;
}
