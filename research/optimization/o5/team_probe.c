/* Dispatch directly by worker rank as Q4 does. This fixture isolates team
   lifetime, including multiple calls to the same R15 provider in one process. */
#define _POSIX_C_SOURCE 200809L
#include "primitives.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t aura_exec_run(uint64_t,void (*)(uint64_t *,const uint64_t **));
enum { MAX_WORKERS=6, MAX_TASKS=8 };
typedef struct { uint64_t enter,exit,gate_waits,gate_ns; } Lane;
static Lane lanes[MAX_WORKERS];
static uint64_t values[MAX_TASKS], workers, tasks, rounds;

static uint64_t process_cpu(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t));
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}

static void work(uint64_t *result,const uint64_t **arg) {
    size_t rank=**arg;
    assert(rank<workers && !lanes[rank].enter);
    Lane *lane=&lanes[rank];
    lane->enter=stamp();
    lane->gate_waits=gate_waits;
    lane->gate_ns=gate_wait_ns;
    for (size_t task=rank;task<tasks;task+=workers) {
        uint64_t x=(task+1)*(task+1);
        for (uint64_t i=0;i<rounds;i++)
            x=x*UINT64_C(6364136223846793005)+UINT64_C(1442695040888963407);
        values[task]=x;
    }
    lane->exit=stamp();
    *result=0;
}

int main(int argc,char **argv) {
    if (argc==1) {
        for (size_t i=0;i<513;i++) {
            uint64_t start=stamp();
            uint64_t end=stamp();
            printf("%lu\n",end-start);
        }
        return 0;
    }
    assert(argc==5);
    workers=strtoul(argv[1],NULL,10);
    tasks=strtoul(argv[2],NULL,10);
    rounds=strtoul(argv[3],NULL,10);
    size_t groups=strtoul(argv[4],NULL,10);
    assert(workers && workers<=MAX_WORKERS && tasks<=MAX_TASKS && groups);
    for (size_t group=0;group<groups;group++) {
        memset(lanes,0,sizeof lanes);
        memset(values,0,sizeof values);
        memset(&team_metrics,0,sizeof team_metrics);
        uint64_t cpu=process_cpu(),start=stamp();
        assert(aura_exec_run(workers,work)==0);
        uint64_t end=stamp();
        cpu=process_cpu()-cpu;
        uint64_t first=UINT64_MAX,last=0,callback=0,gate_ns=0,waits=0;
        for (size_t i=0;i<workers;i++) {
            assert(lanes[i].enter && lanes[i].exit>=lanes[i].enter);
            if (lanes[i].enter<first) first=lanes[i].enter;
            if (lanes[i].exit>last) last=lanes[i].exit;
            callback+=lanes[i].exit-lanes[i].enter;
            waits+=lanes[i].gate_waits;
            gate_ns+=lanes[i].gate_ns;
        }
        printf("{\"elapsedNs\":%lu,\"processCpuNs\":%lu,\"firstEntryNs\":%lu,\"callbackSpanNs\":%lu,\"callbackSumNs\":%lu,"
               "\"lastExitToReturnNs\":%lu,\"allocNs\":%lu,\"creates\":%lu,\"createNs\":%lu,"
               "\"gateNotifyNs\":%lu,\"gateNotifyToEntryNs\":%lu,\"gateWaits\":%lu,\"gateWaitSumNs\":%lu,"
               "\"joins\":%lu,\"joinNs\":%lu,\"destroyNs\":%lu,\"freeNs\":%lu,\"results\":[",
               end-start,cpu,first-start,last-first,callback,end-last,team_metrics.alloc_ns,
               team_metrics.create_count,team_metrics.create_ns,team_metrics.notify_ns,
               team_metrics.gate_open_ns ? first-team_metrics.gate_open_ns : 0,waits,gate_ns,
               team_metrics.joins,team_metrics.join_ns,team_metrics.destroy_ns,team_metrics.free_ns);
        for (size_t i=0;i<tasks;i++) printf("%s%lu",i ? "," : "",values[i]);
        puts("]}");
    }
    return 0;
}
