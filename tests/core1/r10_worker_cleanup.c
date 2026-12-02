/* Only this isolated provider fixture can modify its own mapping descriptor.
   The production scheduler and the allocation/1 ABI stay intact. */
#include "../../runtime/concurrency.c"
#include <assert.h>
#include <stdio.h>

static Word owner,heap,identity;
static Byte *base;

Word aura_r6_step(Word fn,Word frame) {
    assert(fn==1);
    heap=aura_r6_safe_r5(R5_HEAP,0,0,0,0,0);
    owner=aura_r6_safe_r5(R5_NEW,heap,4,1,4,0);
    identity=aura_r6_safe_r5(R5_IDENTITY,owner,0,0,0,0);
    assert(heap && owner && identity);
    pthread_mutex_lock(&registry_lock);
    Buffer *b=buffer_by_id(owner);
    base=b->block.data;
    b->block.data=base+1; /* Linux rejects this base without releasing the mapping. */
    pthread_mutex_unlock(&registry_lock);
    return aura_r6(C_COMPLETE,frame,1,C_U8,0,0);
}

int main(void) {
    Word g=aura_r6(C_GROUP,1,0,0,0,0);
    Word t=aura_r6(C_SPAWN,g,1,C_U32,0,0);
    assert(g && t && aura_r6(C_JOIN,g,0,0,0,0)==1);
    assert(!aura_r6(C_GROUP_DROP,g,0,0,0,0));
    assert(aura_r6(C_STATUS,0,0,0,0,0)==C_RUNTIME_VIOLATION);
    assert(aura_r6(C_EXTRA,0,0,0,0,0)==R5_PROVIDER_REFUSED);
    assert(aura_r6(C_TASK_STATE,t,0,0,0,0)==C_DONE);
    assert(!aura_r6(C_GROUP_DROP,g,0,0,0,0)); /* Retry while provider still fails. */
    assert(aura_r6(C_STATUS,0,0,0,0,0)==C_RUNTIME_VIOLATION);
    pthread_mutex_lock(&registry_lock);
    Buffer *b=buffer_by_id(owner);
    assert(b && b->pending && b->custody==t && b->provider==heap && b->block.token==identity);
    assert(provider_by_id(heap)->used==4);
    b->block.data=base;
    pthread_mutex_unlock(&registry_lock);
    assert(aura_r6(C_GROUP_DROP,g,0,0,0,0)==1);
    assert(!aura_r6(C_TASK_STATE,t,0,0,0,0) && aura_r6(C_STATUS,0,0,0,0,0)==C_INVALID_TASK);
    pthread_mutex_lock(&registry_lock);
    assert(!buffer_by_id(owner) && !provider_by_id(heap));
    pthread_mutex_unlock(&registry_lock);
    assert(aura_r6(C_SHUTDOWN,0,0,0,0,0)==1);
    puts("worker_release=RuntimeViolation cause=ProviderRefused repeated=RuntimeViolation group_and_custody=retained recovery=Ok");
    return 0;
}
