/* White-box checks can constrain the private ID counter and swap two records.
   The production runtime exposes neither operation through its ABI. */
#include "../../runtime/allocation.c"
#include <assert.h>
#include <stdio.h>
#include <sys/resource.h>
#include <unistd.h>

static Word call(Word tag,Word op,Word a,Word b,Word c,Word d) {
    Word n=aura_r5(op,a,b,c,d,0);
    assert(aura_r5(R5_STATUS,0,0,0,0,0)==tag);
    if (tag) assert(n==0);
    return n;
}

#define OK(op,a,b,c,d) call(R5_OK,op,a,b,c,d)

static void populations(void) {
    enum { PROVIDERS=80, OWNERS=600, LOANS=1500 };
    Word pools[PROVIDERS], owners[OWNERS], loans[LOANS];
    for (int i=0;i<PROVIDERS;++i) pools[i]=OK(R5_POOL_SIZED,i ? 1 : OWNERS,4,0,0);
    for (int i=0;i<OWNERS;++i) {
        owners[i]=OK(R5_NEW,pools[0],4,1,4);
        assert(i==0 || owners[i]>owners[i-1]);
        OK(R5_PUSH,owners[i],(Word)i,0,0);
    }
    call(R5_POOL_EXHAUSTED,R5_NEW,pools[0],4,1,4);
    for (int i=0;i<LOANS;++i) loans[i]=OK(R5_BORROW,owners[i%OWNERS],0,1,0);
    for (int i=0;i<LOANS;++i) assert(OK(R5_VREAD,loans[i],0,0,0)==(Word)(i%OWNERS));
    call(R5_BORROW_CONFLICT,R5_FREE,owners[0],pools[0],0,0);
    for (int i=0;i<LOANS;++i) OK(R5_END,loans[i],0,0,0);
    Word identity=OK(R5_IDENTITY,owners[0],0,0,0);
    OK(R5_FREE,owners[0],pools[0],0,0);
    Word next=OK(R5_NEW,pools[0],4,1,4);
    assert(next!=owners[0] && OK(R5_IDENTITY,next,0,0,0)!=identity);
    call(R5_STALE_RESOURCE,R5_FREE,owners[0],pools[0],0,0);
    call(R5_STALE_RESOURCE,R5_PROBE,pools[0],identity,0,0);
    call(R5_STALE_RESOURCE,R5_END,loans[0],0,0,0);
    OK(R5_FREE,next,pools[0],0,0);
    for (int i=1;i<OWNERS;++i) OK(R5_FREE,owners[i],pools[0],0,0);
    for (int i=0;i<PROVIDERS;++i) OK(R5_CLOSE,pools[i],0,0,0);
    OK(R5_TRIM,0,0,0,0);
    assert(!providers.first && !buffers.first && !views.first);
    puts("providers=80 owners=600 loans=1500 stale=StaleResource exhausted=PoolExhausted borrow=BorrowConflict");
}

static void data_and_oom(void) {
    const Word count=1100003;
    Word heap=OK(R5_HEAP,0,0,0,0);
    Word v=OK(R5_NEW,heap,4,count,4);
    for (Word i=0;i<count;++i) OK(R5_PUSH,v,3*i+1,0,0);
    Word original=OK(R5_IDENTITY,v,0,0,0);
    assert(OK(R5_RESIZE,v,count+113,0,0)==1 && OK(R5_IDENTITY,v,0,0,0)!=original);
    for (Word i=0;i<count;++i) assert(OK(R5_READ,v,i,0,0)==3*i+1);
    Word disposable=OK(R5_NEW,heap,1,24u<<20,1);
    struct rlimit saved,limit;
    assert(!getrlimit(RLIMIT_AS,&saved));
    unsigned long pages;
    FILE *vm=fopen("/proc/self/statm","r");
    assert(vm && fscanf(vm,"%lu",&pages)==1);
    fclose(vm);
    limit=saved;
    limit.rlim_cur=pages*(unsigned long)sysconf(_SC_PAGESIZE)+(1u<<20);
    assert(limit.rlim_cur<=saved.rlim_cur && !setrlimit(RLIMIT_AS,&limit));
    call(R5_OUT_OF_MEMORY,R5_NEW,heap,1,8u<<20,1);
    assert(OK(R5_READ,v,count-1,0,0)==3*(count-1)+1);
    OK(R5_FREE,disposable,heap,0,0);
    Word retried=OK(R5_NEW,heap,1,8u<<20,1);
    OK(R5_FREE,retried,heap,0,0);
    assert(!setrlimit(RLIMIT_AS,&saved));
    call(R5_SIZE_OVERFLOW,R5_NEW,heap,4,UINT32_MAX,4);
    OK(R5_FREE,v,heap,0,0);
    OK(R5_CLOSE,heap,0,0,0);
    puts("words=1100003 preserved=1100003 initial=OutOfMemory retry=same-process-same-limit");
}

static void registry_refusals(void) {
    OK(R5_TRIM,0,0,0,0);
    Word ids[RECORDS_PER_PAGE];
    for (Word i=0;i<RECORDS_PER_PAGE;++i) ids[i]=OK(R5_HEAP,0,0,0,0);
    struct rlimit saved,limit;
    assert(!getrlimit(RLIMIT_AS,&saved));
    limit=saved;
    limit.rlim_cur=1;
    assert(!setrlimit(RLIMIT_AS,&limit));
    call(R5_OUT_OF_MEMORY,R5_HEAP,0,0,0,0);
    assert(aura_r5(R5_DIAGNOSTIC,0,0,0,0,0)==R5_METADATA_EXHAUSTED);
    assert(!setrlimit(RLIMIT_AS,&saved));
    for (Word i=0;i<RECORDS_PER_PAGE;++i) OK(R5_CLOSE,ids[i],0,0,0);
    Word p=OK(R5_ARENA,16,0,0,0);
    Word a=OK(R5_NEW,p,1,1,1), b=OK(R5_NEW,p,4,1,4);
    assert(OK(R5_USAGE,p,0,0,0)==8);
    call(R5_LIVE_RESOURCES,R5_RESET,p,0,0,0);
    Buffer *first=buffer_by_id(a), *second=buffer_by_id(b);
    Buffer saved1=*first, saved2=*second;
    *first=saved2;
    *second=saved1;
    call(R5_PROVIDER_REFUSED,R5_CAP,a,0,0,0);
    assert(aura_r5(R5_DIAGNOSTIC,0,0,0,0,0)==R5_INVALID_RECORD);
    *first=saved1;
    *second=saved2;
    Provider *pool=provider_by_id(p);
    pool->used=17;
    call(R5_PROVIDER_REFUSED,R5_NEW,p,4,1,4);
    assert(aura_r5(R5_DIAGNOSTIC,0,0,0,0,0)==R5_INVALID_PROVIDER_STATE);
    pool->used=8;
    OK(R5_FREE,a,p,0,0); OK(R5_FREE,b,p,0,0);
    OK(R5_RESET,p,0,0,0);
    assert(OK(R5_USAGE,p,0,0,0)==0);
    issued=UINT32_MAX; /* Same state as the last successfully allocated legacy token. */
    call(R5_PROVIDER_REFUSED,R5_NEW,p,1,0,1);
    assert(aura_r5(R5_DIAGNOSTIC,0,0,0,0,0)==R5_IDENTITY_EXHAUSTED);
    OK(R5_CLOSE,p,0,0,0);
    OK(R5_TRIM,0,0,0,0);
    puts("metadata=MetadataExhausted id=IdentityExhausted swapped=InvalidRecord provider=InvalidProviderState arena=reset");
}

static void release_refusal(void) {
    Word p=OK(R5_HEAP,0,0,0,0),b=OK(R5_NEW,p,4,1,4);
    OK(R5_PUSH,b,101,0,0);
    Word id=OK(R5_IDENTITY,b,0,0,0);
    Buffer *record=buffer_by_id(b);
    Byte *mapping=record->block.data;
    /* A controlled provider submits an unaligned base. Linux returns EINVAL
       before unmapping anything. The test restores the provider's recorded
       base only after observing the quarantine. */
    record->block.data=mapping+1;
    call(R5_PROVIDER_REFUSED,R5_FREE,b,p,0,0);
    assert(aura_r5(R5_DIAGNOSTIC,0,0,0,0,0)==R5_RELEASE_UNCONFIRMED);
    assert(record->pending && OK(R5_IDENTITY,b,0,0,0)==id);
    call(R5_PROVIDER_REFUSED,R5_READ,b,0,0,0);
    call(R5_PROVIDER_REFUSED,R5_MOVE,b,0,0,0);
    assert(OK(R5_USAGE,p,0,0,0)==4);
    record->block.data=mapping;
    OK(R5_FREE,b,p,0,0);
    call(R5_STALE_RESOURCE,R5_PROBE,p,id,0,0);
    OK(R5_CLOSE,p,0,0,0);
    puts("linux_munmap=EINVAL release=ReleaseUnconfirmed identity=retained quarantine=verified retry=Ok");
}

int main(void) {
    populations();
    data_and_oom();
    release_refusal();
    registry_refusals();
    return 0;
}
