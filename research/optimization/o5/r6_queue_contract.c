/* Functional R6 control. The sole worker holds two barriers while the parent
   fills the four-slot ring across its end and cancels a queued owner. */
#define _POSIX_C_SOURCE 200809L
#include "concurrency.h"
#include "allocation.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>

typedef uint32_t Word;
enum { ECHO=1, GATE, RETURN_OWNER, CANCEL_BEFORE_ENTRY };
static pthread_barrier_t entered, resume;
static Word ran[8], runs;

static Word checked(Word status,Word op,Word a,Word b,Word c,Word d) {
    Word result=aura_r6(op,a,b,c,d,0);
    assert(aura_r6(C_STATUS,0,0,0,0,0)==status);
    return result;
}
#define OK(op,a,b,c,d) checked(C_OK,op,a,b,c,d)
static Word allocation(Word status,Word op,Word a,Word b,Word c,Word d) {
    Word result=aura_r6_safe_r5(op,a,b,c,d,0);
    assert(aura_r6_safe_r5(R5_STATUS,0,0,0,0,0)==status);
    return result;
}
static void meet(pthread_barrier_t *barrier) {
    int rc=pthread_barrier_wait(barrier);
    assert(!rc || rc==PTHREAD_BARRIER_SERIAL_THREAD);
}
Word aura_r6_step(Word fn,Word id) {
    assert(fn==ECHO || fn==GATE || fn==RETURN_OWNER);
    assert(runs<sizeof(ran)/sizeof(*ran));
    ran[runs++]=id;
    if (fn==GATE) {
        meet(&entered);
        meet(&resume);
    }
    Word value=OK(C_ARGUMENT,id,0,0,0);
    assert(OK(C_COMPLETE,id,value,fn==RETURN_OWNER ? C_BUF32 : C_U32,0));
    return 0;
}
int main(void) {
    assert(!pthread_barrier_init(&entered,NULL,2));
    assert(!pthread_barrier_init(&resume,NULL,2));
    Word pre=OK(C_GROUP,2,0,0,0);
    Word first=OK(C_SPAWN,pre,ECHO,C_U32,1), second=OK(C_SPAWN,pre,ECHO,C_U32,2);
    assert(OK(C_JOIN,pre,0,0,0)==2 && OK(C_GROUP_DROP,pre,0,0,0));
    assert(runs==2 && ran[0]==first && ran[1]==second);

    Word provider=allocation(R5_OK,R5_HEAP,0,0,0,0);
    Word keep=allocation(R5_OK,R5_NEW,provider,4,1,4);
    Word discard=allocation(R5_OK,R5_NEW,provider,4,1,4);
    assert(allocation(R5_OK,R5_PUSH,keep,789,0,0));
    Word keep_token=allocation(R5_OK,R5_IDENTITY,keep,0,0,0);
    Word discard_token=allocation(R5_OK,R5_IDENTITY,discard,0,0,0);
    assert(keep_token!=discard_token);

    Word group=OK(C_GROUP,4,0,0,0), ids[4];
    ids[0]=OK(C_SPAWN,group,GATE,C_U32,3);
    meet(&entered);
    ids[1]=OK(C_SPAWN,group,RETURN_OWNER,C_BUF32,keep);
    ids[2]=OK(C_SPAWN,group,CANCEL_BEFORE_ENTRY,C_BUF32,discard);
    ids[3]=OK(C_SPAWN,group,ECHO,C_U32,42);
    assert(OK(C_TASK_STATE,ids[0],0,0,0)==C_RUNNING);
    for (unsigned i=1;i<4;++i) assert(OK(C_TASK_STATE,ids[i],0,0,0)==C_READY);
    assert(!checked(C_INVALID_GROUP,C_SHUTDOWN,0,0,0,0));
    assert(OK(C_CANCEL,ids[2],0,0,0) && OK(C_CANCEL,ids[2],0,0,0));
    assert(OK(C_TASK_STATE,ids[2],0,0,0)==C_READY);
    assert(allocation(R5_OK,R5_PROBE,provider,discard_token,0,0));
    allocation(R5_STALE_RESOURCE,R5_FREE,discard,provider,0,0);
    assert(allocation(R5_OK,R5_USAGE,provider,0,0,0)==8);
    meet(&resume);
    assert(OK(C_JOIN,group,0,0,0)==4);
    assert(runs==5 && ran[2]==ids[0] && ran[3]==ids[1] && ran[4]==ids[3]);
    for (unsigned i=0;i<4;++i) {
        assert(OK(C_RESULT_AT,group,i,0,0)==ids[i]);
        assert(OK(C_TASK_STATE,ids[i],0,0,0)==C_DONE);
    }
    assert(OK(C_RESULT,ids[0],0,0,0)==3 && OK(C_RESULT,ids[3],0,0,0)==42);
    checked(C_CANCELLED,C_RESULT,ids[2],0,0,0);
    allocation(R5_STALE_RESOURCE,R5_PROBE,provider,discard_token,0,0);
    assert(allocation(R5_OK,R5_USAGE,provider,0,0,0)==4);
    Word returned=OK(C_RESULT,ids[1],0,0,0);
    checked(C_ALREADY_TAKEN,C_RESULT,ids[1],0,0,0);
    assert(returned!=keep && allocation(R5_OK,R5_IDENTITY,returned,0,0,0)==keep_token);
    assert(allocation(R5_OK,R5_READ,returned,0,0,0)==789);
    assert(allocation(R5_OK,R5_FREE,returned,provider,0,0));
    allocation(R5_STALE_RESOURCE,R5_FREE,returned,provider,0,0);
    assert(allocation(R5_OK,R5_USAGE,provider,0,0,0)==0);
    assert(OK(C_GROUP_DROP,group,0,0,0) && allocation(R5_OK,R5_CLOSE,provider,0,0,0));
    assert(OK(C_SHUTDOWN,0,0,0,0));
    assert(!pthread_barrier_destroy(&entered) && !pthread_barrier_destroy(&resume));
    puts("ready shutdown InvalidGroup; empty shutdown OK; FIFO wrap; 4 DONE, 3 callbacks; provider bytes 8/4/0; second take AlreadyTaken; second free StaleResource");
}
