#ifndef AURA_CONCURRENCY_H
#define AURA_CONCURRENCY_H
#include <stdint.h>

/* Six unsigned SysV words. STATUS and EXTRA read the calling thread's latest
   outcome. The application dispatch table admits only checked task functions. */
enum aura_r6_op {
    C_STATUS=0,C_EXTRA,C_GROUP,C_SPAWN,C_JOIN,C_RESULT,C_CANCEL,C_GROUP_DROP,
    C_ARGUMENT,C_PC,C_LOAD,C_STORE,C_SUSPEND,C_SIGNAL,C_COMPLETE,C_FAIL,C_CHECK,
    C_CHANNEL,C_SEND,C_RECEIVE,C_CLOSE,C_DESTROY,
    C_MUTEX,C_LOCK,C_GET,C_SET,C_UNLOCK,C_MUTEX_DROP,C_AWAIT,
    C_PEAK,C_WORKERS,C_RESULT_AT,C_TASK_STATE,C_SHUTDOWN,C_YIELD,C_INSPECT,C_RELEASE_BUF
};
enum aura_r6_tag {
    C_OK=0,C_REGISTRATION_FAILED,C_CANCELLED,C_TASK_ERROR,C_FULL,C_CLOSED,C_EMPTY,
    C_INVALID_TASK,C_INVALID_GROUP,C_PENDING,C_MUTEX_MISUSE,C_RUNTIME_VIOLATION,
    C_BORROW_CONFLICT,C_WRONG_TYPE,C_RESOURCE_LIMIT,C_ALREADY_TAKEN
};
enum aura_r6_kind {
    C_U8=1,C_U32,C_BUF8,C_BUF32,C_SHARED8,C_SHARED32,C_LOCKED,C_PORT,C_SUM
};
enum aura_r6_state { C_READY=1,C_RUNNING,C_WAITING,C_CLEANING,C_DONE };
uint32_t aura_r6(uint32_t op,uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e);
uint32_t aura_r6_safe_r5(uint32_t op,uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e);
uint32_t aura_r6_safe_stack(void *base,uint32_t length,uint32_t width);
uint32_t aura_r6_step(uint32_t function_id,uint32_t frame_id);
#endif
