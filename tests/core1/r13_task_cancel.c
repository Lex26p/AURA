/* Cancellation with a live nested borrow and a real, refused Linux release.
   The worker's syscall filter ends with that thread; the parent can retry.
   Registry access below is read-only observation under the scheduler lock. */
#define _GNU_SOURCE
#include "../../runtime/concurrency.c"
#include <assert.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready_event = PTHREAD_COND_INITIALIZER;
static int ready_to_cancel, cancellation_sent;
static Word heap_id, owner_id, block_id, child_loan;

static void refuse_unmap_in_worker(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_munmap, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EAGAIN),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program = {sizeof(code)/sizeof(code[0]), code};
    assert(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    assert(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0);
}

Word aura_r6_step(Word fn, Word frame) {
    assert(fn == 1);
    heap_id = aura_r6_safe_r5(R5_HEAP,0,0,0,0,0);
    owner_id = aura_r6_safe_r5(R5_NEW,heap_id,4,2,4,0);
    block_id = aura_r6_safe_r5(R5_IDENTITY,owner_id,0,0,0,0);
    assert(heap_id && owner_id && block_id);
    assert(aura_r6_safe_r5(R5_PUSH,owner_id,93,0,0,0));
    child_loan = aura_r6_safe_r5(R5_BORROW,owner_id,0,1,0,0);
    assert(child_loan);
    refuse_unmap_in_worker();
    pthread_mutex_lock(&gate);
    ready_to_cancel = 1;
    pthread_cond_broadcast(&ready_event);
    while (!cancellation_sent) pthread_cond_wait(&ready_event,&gate);
    pthread_mutex_unlock(&gate);
    assert(aura_r6(C_CHECK,frame,0,0,0,0));
    return 0;
}

int main(void) {
    Word group = aura_r6(C_GROUP,1,0,0,0,0);
    Word task = aura_r6(C_SPAWN,group,1,C_U32,0,0);
    assert(group && task);
    pthread_mutex_lock(&gate);
    while (!ready_to_cancel) pthread_cond_wait(&ready_event,&gate);
    assert(!aura_r6(C_RELEASE_BUF,owner_id,0,0,0,0));
    assert(aura_r6(C_STATUS,0,0,0,0,0) == C_WRONG_TYPE);
    assert(aura_r6(C_CANCEL,task,0,0,0,0));
    cancellation_sent = 1;
    pthread_cond_broadcast(&ready_event);
    pthread_mutex_unlock(&gate);
    assert(aura_r6(C_JOIN,group,0,0,0,0) == 1);
    assert(!aura_r6(C_INSPECT,task,0,0,0,0));
    assert(aura_r6(C_STATUS,0,0,0,0,0) == C_RUNTIME_VIOLATION);
    assert(aura_r6(C_EXTRA,0,0,0,0,0) == R5_PROVIDER_REFUSED);
    pthread_mutex_lock(&registry_lock);
    Buffer *b = buffer_by_id(owner_id);
    assert(b && b->custody == task && b->block.token == block_id && b->pending);
    assert(!view_by_id(child_loan) && task_find(task)->cleanup_pending);
    pthread_mutex_unlock(&registry_lock);
    assert(aura_r6(C_GROUP_DROP,group,0,0,0,0));
    pthread_mutex_lock(&registry_lock);
    assert(!buffer_by_id(owner_id) && !provider_by_id(heap_id) && !task_find(task));
    pthread_mutex_unlock(&registry_lock);
    assert(aura_r6(C_SHUTDOWN,0,0,0,0,0));
    printf("cancelled=%u identity=%u borrowClosed=1 pending=1 retry=1 live=0\n",task,block_id);
    return 0;
}
