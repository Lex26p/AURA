#ifndef AURA_CORE1_REGIONS_H
#define AURA_CORE1_REGIONS_H

#include <stdint.h>

/* Linux x86-64. All addresses in this ABI are supplied by checked lowering.
   A user-facing owner holds only its monotonic identity. */
typedef uint64_t RWord;
enum RegionStatus {
    R_OK, R_NULL, R_TYPE, R_ALIGNMENT, R_ORIGIN, R_STALE, R_SPACE,
    R_BOUNDS, R_OVERFLOW, R_PERMISSION, R_LINUX, R_INVALID_SIZE,
    R_OOM, R_BORROWED, R_PENDING, R_UNCERTAIN, R_CONSUMED, R_BUSY
};
enum RegionOp {
    R_ANON=1, R_OPEN, R_FILE, R_RESIZE, R_SYNC, R_CLOSE, R_RETRY, R_PARK,
    R_CHECK, R_ID, R_LENGTH, R_GENERATION, R_ERRNO, R_LIVE, R_PARKED,
    R_COLLECT, R_QUEUED, R_PROVIDER,
    R_RAW_OF, R_RAW_ADD, R_RAW_TOKEN, R_RAW_FROM, R_RAW_CAST,
    R_RAW_READ, R_RAW_WRITE
};
typedef struct { void *address; RWord bytes, id; } RegionView;
typedef struct {
    RWord id, generation, space, offset, start, end, type, rights;
} RegionPointer;

void aura_region_op(void *result,RWord operation,const RWord *args);
RWord aura_region_base(RWord id,RWord offset,RWord bytes,RWord rights,void *out3);
RWord aura_region_reborrow(void *out3,const void *basis3,const void *raw,RWord bytes,RWord type,
                           RWord rights,const RWord *scope);
void aura_region_end_local(RWord *scope);
void aura_region_moved(RWord id);
void aura_region_drop(RWord id);
void aura_region_pending_drop(RWord id);
RWord aura_region_finished(void);
RWord aura_region_vec_reserve(void *vec,RWord width,RWord required);
void aura_region_vec_finish(void *vec,RWord width);
#endif
