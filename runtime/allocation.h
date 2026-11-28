#ifndef AURA_ALLOCATION_H
#define AURA_ALLOCATION_H

#include <stdint.h>

/* Private SysV AMD64 contract used by checked allocation/1 lowering. */
enum aura_r5_status {
    R5_OK, R5_INSUFFICIENT_CAPACITY, R5_OUT_OF_MEMORY, R5_INVALID_SIZE,
    R5_INVALID_ALIGNMENT, R5_PROVIDER_REFUSED, R5_POOL_EXHAUSTED,
    R5_ARENA_EXHAUSTED, R5_STALE_RESOURCE, R5_WRONG_PROVIDER,
    R5_BORROW_CONFLICT, R5_BOUNDS, R5_SIZE_OVERFLOW, R5_LIVE_RESOURCES,
    R5_ELEMENT_TYPE_MISMATCH
};

enum aura_r5_operation {
    R5_STATUS, R5_HEAP, R5_POOL, R5_ARENA, R5_RESET, R5_CLOSE, R5_USAGE,
    R5_NEW, R5_LEN, R5_CAP, R5_EMPTY, R5_READ, R5_WRITE, R5_PUSH, R5_POP,
    R5_RESIZE, R5_FREE, R5_MOVE, R5_IDENTITY, R5_PROBE, R5_BORROW, R5_SUB,
    R5_SPLIT, R5_RIGHT, R5_END, R5_VLEN, R5_VEMPTY, R5_VREAD, R5_VWRITE,
    R5_STACK_END, R5_ABORT
};

uint32_t aura_r5(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e);
uint32_t aura_r5_stack(void *base, uint32_t length, uint32_t width);

#endif
