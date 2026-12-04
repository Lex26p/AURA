/* Small hosted ABI client. Each ID, result slot and release uses the real R6. */
#define _POSIX_C_SOURCE 200809L
#include "concurrency.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <time.h>

static uint64_t ns(clockid_t clock) {
    struct timespec t;
    assert(clock_gettime(clock,&t)==0);
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}

static uint32_t ok(uint32_t op,uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e) {
    uint32_t result=aura_r6(op,a,b,c,d,e);
    assert(aura_r6(C_STATUS,0,0,0,0,0)==C_OK);
    return result;
}

#ifdef TRACE
extern void o5_dump(void);
extern void o5_useful(uint32_t id,uint64_t elapsed);
#endif
static uint32_t rounds;

static long process_high_water_kib(void) {
    FILE *file=fopen("/proc/self/status","r");
    assert(file);
    char line[256];
    long kib=0;
    while (fgets(line,sizeof(line),file))
        if (sscanf(line,"VmHWM: %ld kB",&kib)==1) break;
    fclose(file);
    assert(kib>0);
    return kib;
}

uint32_t aura_r6_step(uint32_t fn,uint32_t frame) {
    assert(fn==1);
    uint32_t x=ok(C_ARGUMENT,frame,0,0,0,0);
#ifdef TRACE
    uint64_t start=ns(CLOCK_MONOTONIC);
#endif
    uint32_t result=x*x;
    for (uint32_t i=0;i<rounds;++i) result=result*1664525u+1013904223u;
#ifdef TRACE
    o5_useful(frame,ns(CLOCK_MONOTONIC)-start);
#endif
    assert(ok(C_COMPLETE,frame,result,C_U32,0,0));
    return 0;
}

int main(int argc,char **argv) {
    assert(argc==4);
    unsigned tasks=(unsigned)strtoul(argv[1],NULL,10);
    unsigned groups=(unsigned)strtoul(argv[2],NULL,10);
    rounds=(uint32_t)strtoul(argv[3],NULL,10);
    assert(tasks<=48 && groups<=3 && groups>0);
    uint32_t ids[48],values[3][48];
    uint64_t group_open[3],spawn[3],join[3],drop[3];
    struct rusage before,usage;
    assert(getrusage(RUSAGE_SELF,&before)==0);
    uint64_t wall=ns(CLOCK_MONOTONIC),cpu=ns(CLOCK_PROCESS_CPUTIME_ID);
    for (unsigned g=0;g<groups;++g) {
        uint64_t begin=ns(CLOCK_MONOTONIC);
        uint32_t group=ok(C_GROUP,tasks,0,0,0,0);
        uint64_t a=ns(CLOCK_MONOTONIC);
        for (unsigned i=0;i<tasks;++i) {
            ids[i]=ok(C_SPAWN,group,1,C_U32,i+1,0);
            assert(ids[i] && (!i || ids[i]>ids[i-1]));
        }
        uint64_t b=ns(CLOCK_MONOTONIC);
        assert(ok(C_JOIN,group,0,0,0,0)==tasks);
        uint64_t c=ns(CLOCK_MONOTONIC);
        for (unsigned i=0;i<tasks;++i) {
            assert(ok(C_RESULT_AT,group,i,0,0,0)==ids[i]);
            assert(ok(C_TASK_STATE,ids[i],0,0,0,0)==C_DONE);
            values[g][i]=ok(C_RESULT,ids[i],0,0,0,0);
        }
        uint64_t d=ns(CLOCK_MONOTONIC);
        assert(ok(C_GROUP_DROP,group,0,0,0,0));
        group_open[g]=a-begin; spawn[g]=b-a; join[g]=c-b; drop[g]=ns(CLOCK_MONOTONIC)-d;
    }
    uint64_t stop=ns(CLOCK_MONOTONIC);
    assert(ok(C_SHUTDOWN,0,0,0,0,0));
    uint64_t end=ns(CLOCK_MONOTONIC),end_cpu=ns(CLOCK_PROCESS_CPUTIME_ID);
    assert(getrusage(RUSAGE_SELF,&usage)==0);
    printf("run %" PRIu64 " %" PRIu64 " %ld %ld %ld %" PRIu64 "\n",
           end-wall,end_cpu-cpu,process_high_water_kib(),usage.ru_nvcsw-before.ru_nvcsw,
           usage.ru_nivcsw-before.ru_nivcsw,end-stop);
    for (unsigned g=0;g<groups;++g) {
        printf("group %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
               group_open[g],spawn[g],join[g],drop[g]);
        printf("values");
        for (unsigned i=0;i<tasks;++i) printf(" %u",values[g][i]);
        putchar('\n');
    }
#ifdef TRACE
    o5_dump();
#endif
}
