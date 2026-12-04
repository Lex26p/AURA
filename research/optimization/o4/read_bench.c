/* A hosted ABI measurement client. All grants, reads and joins go through R6. */
#define _XOPEN_SOURCE 700
#include "allocation.h"
#include "concurrency.h"
#include "probe.h"
#include <assert.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef uint32_t Word;
typedef struct {
    uint64_t begin, end, cpu, completed, errors, sum;
    ReadProbe trace;
} Result;

_Thread_local ReadProbe o4_probe;
static Result lanes[4];
static pthread_barrier_t ready;
static Word workers, iterations, stale_owner;
static const Word payload = 81723541;

static uint64_t clock_ns(clockid_t id) {
    struct timespec ts;
    assert(clock_gettime(id,&ts)==0);
    return UINT64_C(1000000000)*(uint64_t)ts.tv_sec+(uint64_t)ts.tv_nsec;
}

uint64_t o4_clock(void) { return clock_ns(CLOCK_MONOTONIC); }

static Word task(Word op, Word a, Word b, Word c, Word d, Word e) {
    Word value=aura_r6(op,a,b,c,d,e);
    assert(aura_r6(C_STATUS,0,0,0,0,0)==C_OK);
    return value;
}

static Word allocation(Word op, Word a, Word b, Word c, Word d) {
    Word value=aura_r6_safe_r5(op,a,b,c,d,0);
    assert(aura_r6_safe_r5(R5_STATUS,0,0,0,0,0)==R5_OK);
    return value;
}

Word aura_r6_step(Word fn, Word frame) {
    Word owner=task(C_ARGUMENT,frame,0,0,0,0);
    Word lane=aura_r6(C_EXTRA,0,0,0,0,0);
    assert(fn==1 && owner && lane<workers);
    Word target=stale_owner ? stale_owner : owner;
    Word expected=stale_owner ? 0 : payload;
    Word status=stale_owner ? R5_STALE_RESOURCE : R5_OK;
    int rc=pthread_barrier_wait(&ready);
    assert(!rc || rc==PTHREAD_BARRIER_SERIAL_THREAD);
    Result *r=&lanes[lane];
    o4_probe=(ReadProbe){.active=1,.owner=target};
    r->begin=o4_clock();
    uint64_t start_cpu=clock_ns(CLOCK_THREAD_CPUTIME_ID);
    for (Word i=0;i<iterations/workers;++i) {
        Word value=aura_r6_safe_r5(R5_READ,target,0,0,0,0);
        Word tag=aura_r6_safe_r5(R5_STATUS,0,0,0,0,0);
        Word reason=aura_r6_safe_r5(R5_DIAGNOSTIC,0,0,0,0,0);
        r->errors+=value!=expected || tag!=status || reason!=R5_REASON_NONE;
        r->sum+=value;
        ++r->completed;
    }
    r->cpu=clock_ns(CLOCK_THREAD_CPUTIME_ID)-start_cpu;
    r->end=o4_clock();
    r->trace=o4_probe;
    o4_probe.active=0;
    rc=pthread_barrier_wait(&ready);
    assert(!rc || rc==PTHREAD_BARRIER_SERIAL_THREAD);
    return task(C_COMPLETE,frame,(Word)r->completed,C_U32,0,0);
}

static uint64_t high_water_kib(void) {
    FILE *file=fopen("/proc/self/status","r");
    assert(file);
    char line[256];
    uint64_t value=0;
    while (fgets(line,sizeof(line),file)) {
        if (sscanf(line,"VmHWM: %" SCNu64 " kB",&value)==1) break;
    }
    fclose(file);
    assert(value);
    return value;
}

int main(int argc, char **argv) {
    assert(argc==6);
    Word count=(Word)strtoul(argv[1],NULL,10);
    Word index=(Word)strtoul(argv[2],NULL,10);
    workers=(Word)strtoul(argv[3],NULL,10);
    iterations=(Word)strtoul(argv[4],NULL,10);
    int stale=strcmp(argv[5],"stale")==0;
    assert(count && index<count && workers && workers<=4 && iterations && !(iterations%workers));
    assert(!setenv("AURA_WORKERS",argv[3],1));
    Word *owners=calloc(count,sizeof(*owners));
    assert(owners && !pthread_barrier_init(&ready,NULL,workers));
    Word provider=allocation(R5_HEAP,0,0,0,0);
    for (Word i=0;i<count;++i) {
        owners[i]=allocation(R5_NEW,provider,4,1,4);
        assert(owners[i] && allocation(R5_PUSH,owners[i],payload,0,0));
    }
    if (stale) {
        stale_owner=owners[index];
        owners[index]=allocation(R5_MOVE,stale_owner,0,0,0);
        assert(owners[index] && owners[index]!=stale_owner);
    }
    Word group=task(C_GROUP,workers,0,0,0,0);
    assert(group);
    Word tasks[4]={0};
    for (Word i=0;i<workers;++i)
        tasks[i]=task(C_SPAWN,group,1,C_SHARED32,owners[index],i);
    assert(task(C_JOIN,group,0,0,0,0)==workers);
    assert(task(C_PEAK,0,0,0,0,0)==workers);
    assert(task(C_WORKERS,0,0,0,0,0)==workers);
    uint64_t first=UINT64_MAX,last=0,cpu=0,completed=0,errors=0,sum=0;
    ReadProbe total={0};
    for (Word i=0;i<workers;++i) {
        Result *r=&lanes[i];
        assert(task(C_RESULT,tasks[i],0,0,0,0)==iterations/workers);
        if (r->begin<first) first=r->begin;
        if (r->end>last) last=r->end;
        cpu+=r->cpu; completed+=r->completed; errors+=r->errors; sum+=r->sum;
        total.searches+=r->trace.searches;
        total.visited+=r->trace.visited;
        total.found+=r->trace.found;
        total.mismatches+=r->trace.mismatches;
        total.lock_count+=r->trace.lock_count;
        total.wait_ns+=r->trace.wait_ns;
        total.hold_ns+=r->trace.hold_ns;
    }
    assert(completed==iterations && !errors && !total.mismatches);
    assert(sum==(stale ? 0 : (uint64_t)iterations*payload));
    uint64_t rss=high_water_kib();
    assert(task(C_GROUP_DROP,group,0,0,0,0));
    for (Word i=0;i<count;++i) assert(allocation(R5_FREE,owners[i],provider,0,0));
    assert(allocation(R5_CLOSE,provider,0,0,0) && task(C_SHUTDOWN,0,0,0,0,0));
    free(owners);
    assert(!pthread_barrier_destroy(&ready));
    printf("{\"completed\":%" PRIu64 ",\"errors\":%" PRIu64 ",\"checksum\":%" PRIu64
           ",\"wallNs\":%" PRIu64 ",\"workerCpuNs\":%" PRIu64 ",\"peakRssKiB\":%" PRIu64
           ",\"searches\":%" PRIu64 ",\"visited\":%" PRIu64 ",\"found\":%" PRIu64
           ",\"wrongSearchID\":%" PRIu64 ",\"lockCount\":%" PRIu64 ",\"lockWaitNs\":%" PRIu64
           ",\"lockHoldNs\":%" PRIu64 ",\"peakWorkers\":%u}\n",
           completed,errors,sum,last-first,cpu,rss,total.searches,total.visited,total.found,
           total.mismatches,total.lock_count,total.wait_ns,total.hold_ns,workers);
}
