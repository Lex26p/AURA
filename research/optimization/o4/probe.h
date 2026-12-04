#ifndef O4_PROBE_H
#define O4_PROBE_H
#include <stdint.h>

/* Private to the measurement executable, one counter set per worker. */
typedef struct {
    uint64_t searches, visited, found, mismatches, lock_count, wait_ns, hold_ns;
    uint32_t owner;
    int active;
} ReadProbe;

extern _Thread_local ReadProbe o4_probe;
uint64_t o4_clock(void);
#endif
