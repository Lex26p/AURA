#ifndef AURA_O5_PRIMITIVES_H
#define AURA_O5_PRIMITIVES_H
#include <stdint.h>
#include <time.h>

enum Phase { IDLE, SEND, RECEIVE, CLOSE_PORT, GUARD, PHASES };
typedef struct {
    uint64_t locks, wait_ns, hold_ns, copy_calls, copy_bytes, copy_ns;
    uint64_t clear_calls, clear_bytes, clear_ns;
} Sample;
extern _Thread_local enum Phase phase;
extern _Thread_local Sample metrics[PHASES];
typedef struct {
    uint64_t alloc_ns, create_count, create_ns, gate_open_ns, notify_ns;
    uint64_t joins, join_ns, free_ns, destroy_ns;
} TeamMetrics;
extern TeamMetrics team_metrics;
extern _Thread_local uint64_t gate_wait_ns, gate_waits;
static inline uint64_t stamp(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
#endif
