/* Direct cross-check of the private allocation/1 ABI on Linux x86-64.
   The public language tests exercise static ownership and compiler lowering. */
#include "../../runtime/allocation.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

typedef uint32_t W;

static void check(int condition, const char *expression, int line) {
    if (!condition) {
        fprintf(stderr, "line %d: %s\n", line, expression);
        exit(1);
    }
}
#define CHECK(x) check((x), #x, __LINE__)

static W request(W status, W op, W a, W b, W c, W d) {
    W value=aura_r5(op,a,b,c,d,0);
    W tag=aura_r5(R5_STATUS,0,0,0,0,0);
    if (tag!=status || (tag && value)) {
        fprintf(stderr,"op %u wanted status %u, got %u payload %u\n",op,status,tag,value);
        exit(1);
    }
    return value;
}

static void heap_growth(void) {
    W p=request(R5_OK,R5_HEAP,0,0,0,0);
    W b=request(R5_OK,R5_NEW,p,4,0,4);
    CHECK(request(R5_OK,R5_EMPTY,b,0,0,0)==1);
    request(R5_OK,R5_RESIZE,b,3,0,0);
    W first=request(R5_OK,R5_IDENTITY,b,0,0,0);
    request(R5_OK,R5_PUSH,b,0xffffffffu,0,0);
    request(R5_OK,R5_PUSH,b,70000,0,0);
    request(R5_OK,R5_RESIZE,b,8,0,0);
    W next=request(R5_OK,R5_IDENTITY,b,0,0,0);
    CHECK(next && first && next!=first);
    request(R5_STALE_RESOURCE,R5_PROBE,p,first,0,0);
    CHECK(request(R5_OK,R5_PROBE,p,next,0,0)==1);
    CHECK(request(R5_OK,R5_READ,b,0,0,0)==0xffffffffu);
    CHECK(request(R5_OK,R5_READ,b,1,0,0)==70000);
    request(R5_OK,R5_WRITE,b,1,80001,0);
    request(R5_OK,R5_PUSH,b,9,0,0);
    CHECK(request(R5_OK,R5_POP,b,0,0,0)==9);
    CHECK(request(R5_OK,R5_POP,b,0,0,0)==80001);
    W moved=request(R5_OK,R5_MOVE,b,0,0,0);
    CHECK(b!=moved && request(R5_OK,R5_IDENTITY,moved,0,0,0)==next);
    request(R5_STALE_RESOURCE,R5_FREE,b,p,0,0);
    request(R5_STALE_RESOURCE,R5_LEN,b,0,0,0);
    request(R5_OK,R5_FREE,moved,p,0,0);
    request(R5_STALE_RESOURCE,R5_FREE,moved,p,0,0);
    request(R5_OK,R5_CLOSE,p,0,0,0);
    puts("heap allocation, growth, move and exactly-once release: OK");
}

static void partial_initialization(void) {
    W p=request(R5_OK,R5_HEAP,106,0,0,0);
    W b=request(R5_OK,R5_NEW,p,1,100,1);
    W id=request(R5_OK,R5_IDENTITY,b,0,0,0);
    for (W n=0; n<37; ++n) request(R5_OK,R5_PUSH,b,n,0,0);
    request(R5_OUT_OF_MEMORY,R5_RESIZE,b,200,0,0);
    request(R5_INSUFFICIENT_CAPACITY,R5_RESIZE,b,36,0,0);
    request(R5_ELEMENT_TYPE_MISMATCH,R5_PUSH,b,256,0,0);
    CHECK(request(R5_OK,R5_IDENTITY,b,0,0,0)==id);
    CHECK(request(R5_OK,R5_CAP,b,0,0,0)==100);
    CHECK(request(R5_OK,R5_LEN,b,0,0,0)==37);
    for (W n=0; n<37; ++n) CHECK(request(R5_OK,R5_READ,b,n,0,0)==n);
    request(R5_BOUNDS,R5_READ,b,37,0,0);
    request(R5_BOUNDS,R5_WRITE,b,37,3,0);
    request(R5_OK,R5_PUSH,b,253,0,0);
    CHECK(request(R5_OK,R5_READ,b,37,0,0)==253);
    request(R5_OK,R5_FREE,b,p,0,0);
    CHECK(request(R5_OK,R5_USAGE,p,0,0,0)==0);
    request(R5_OK,R5_CLOSE,p,0,0,0);
    puts("failure preserves owner, identity, capacity and 37 initialized values: OK");
}

static void fixed_pool(void) {
    W p=request(R5_OK,R5_POOL,2,16,0,0);
    W other=request(R5_OK,R5_POOL,1,16,0,0);
    W a=request(R5_OK,R5_NEW,p,4,4,4), b=request(R5_OK,R5_NEW,p,1,4,1);
    W id=request(R5_OK,R5_IDENTITY,b,0,0,0);
    request(R5_POOL_EXHAUSTED,R5_NEW,p,4,1,4);
    request(R5_INSUFFICIENT_CAPACITY,R5_NEW,p,4,5,4);
    request(R5_OK,R5_PUSH,b,11,0,0);
    request(R5_POOL_EXHAUSTED,R5_RESIZE,b,8,0,0);
    CHECK(request(R5_OK,R5_READ,b,0,0,0)==11);
    CHECK(request(R5_OK,R5_IDENTITY,b,0,0,0)==id);
    request(R5_WRONG_PROVIDER,R5_FREE,b,other,0,0);
    request(R5_WRONG_PROVIDER,R5_PROBE,other,id,0,0);
    request(R5_OK,R5_FREE,b,p,0,0);
    W reused=request(R5_OK,R5_NEW,p,1,8,1);
    request(R5_STALE_RESOURCE,R5_PROBE,p,id,0,0);
    request(R5_STALE_RESOURCE,R5_PUSH,b,11,0,0);
    CHECK(request(R5_OK,R5_IDENTITY,reused,0,0,0)!=id);
    CHECK(request(R5_OK,R5_EMPTY,reused,0,0,0)==1);
    request(R5_OK,R5_FREE,a,p,0,0);
    request(R5_OK,R5_FREE,reused,p,0,0);
    request(R5_OK,R5_CLOSE,p,0,0,0);
    request(R5_OK,R5_CLOSE,other,0,0,0);
    puts("pool exhaustion, origin and stale slot protection: OK");
}

static void arena(void) {
    W p=request(R5_OK,R5_ARENA,16,0,0,0);
    W a=request(R5_OK,R5_NEW,p,1,1,1);
    W b=request(R5_OK,R5_NEW,p,4,1,8);
    CHECK(request(R5_OK,R5_USAGE,p,0,0,0)==12);
    request(R5_ARENA_EXHAUSTED,R5_NEW,p,4,2,4);
    request(R5_OK,R5_PUSH,b,70000,0,0);
    W v=request(R5_OK,R5_BORROW,b,0,1,0);
    request(R5_BORROW_CONFLICT,R5_RESET,p,0,0,0);
    request(R5_BORROW_CONFLICT,R5_CLOSE,p,0,0,0);
    request(R5_OK,R5_END,v,0,0,0);
    request(R5_LIVE_RESOURCES,R5_RESET,p,0,0,0);
    request(R5_LIVE_RESOURCES,R5_CLOSE,p,0,0,0);
    request(R5_OK,R5_FREE,a,p,0,0);
    request(R5_OK,R5_FREE,b,p,0,0);
    CHECK(request(R5_OK,R5_USAGE,p,0,0,0)==12);
    request(R5_OK,R5_RESET,p,0,0,0);
    CHECK(request(R5_OK,R5_USAGE,p,0,0,0)==0);
    request(R5_OK,R5_CLOSE,p,0,0,0);
    puts("arena alignment, exhaustion, loan and child obligations, reset: OK");
}

static void ranges(void) {
    W p=request(R5_OK,R5_HEAP,0,0,0,0);
    W b=request(R5_OK,R5_NEW,p,4,4,4);
    for (W n=0; n<4; ++n) request(R5_OK,R5_PUSH,b,70000+n,0,0);
    W m=request(R5_OK,R5_BORROW,b,1,4,1);
    W sub=request(R5_OK,R5_SUB,m,0,2,1);
    request(R5_BORROW_CONFLICT,R5_VLEN,m,0,0,0);
    request(R5_BOUNDS,R5_SPLIT,sub,3,0,0);
    W left=request(R5_OK,R5_SPLIT,sub,1,0,0);
    W right=request(R5_OK,R5_RIGHT,0,0,0,0);
    CHECK(request(R5_OK,R5_VLEN,left,0,0,0)==1);
    request(R5_OK,R5_VWRITE,left,0,80001,0);
    request(R5_OK,R5_VWRITE,right,0,80002,0);
    request(R5_OK,R5_END,right,0,0,0);
    request(R5_BORROW_CONFLICT,R5_VLEN,sub,0,0,0);
    request(R5_OK,R5_END,left,0,0,0);
    request(R5_OK,R5_END,sub,0,0,0);
    request(R5_BORROW_CONFLICT,R5_FREE,b,p,0,0);
    request(R5_BORROW_CONFLICT,R5_MOVE,b,0,0,0);
    request(R5_BORROW_CONFLICT,R5_RESIZE,b,7,0,0);
    CHECK(request(R5_OK,R5_READ,b,0,0,0)==70000);
    request(R5_BORROW_CONFLICT,R5_READ,b,1,0,0);
    request(R5_OK,R5_END,m,0,0,0);
    W read=request(R5_OK,R5_BORROW,b,1,2,0);
    request(R5_BORROW_CONFLICT,R5_RESIZE,b,7,0,0);
    request(R5_BORROW_CONFLICT,R5_VWRITE,read,0,1,0);
    CHECK(request(R5_OK,R5_VREAD,read,0,0,0)==80001);
    request(R5_OK,R5_END,read,0,0,0);
    request(R5_OK,R5_RESIZE,b,7,0,0);
    CHECK(request(R5_OK,R5_READ,b,2,0,0)==80002);
    request(R5_OK,R5_FREE,b,p,0,0);
    request(R5_OK,R5_CLOSE,p,0,0,0);
    W local[2]={42,10};
    W stack=aura_r5_stack(local,2,4);
    W view=request(R5_OK,R5_BORROW,stack,0,2,1);
    request(R5_OK,R5_VWRITE,view,0,33,0);
    CHECK(local[0]==33);
    request(R5_OK,R5_END,view,0,0,0);
    request(R5_OK,R5_STACK_END,stack,0,0,0);
    puts("Buf and stack reference the original data through nested/split loans: OK");
}

static void provider_failures(void) {
    W p=request(R5_OK,R5_HEAP,0,0,0,0);
    request(R5_INVALID_SIZE,R5_POOL,0,64,0,0);
    request(R5_INVALID_SIZE,R5_ARENA,0,0,0,0);
    request(R5_PROVIDER_REFUSED,R5_POOL,257,4,0,0);
    request(R5_SIZE_OVERFLOW,R5_NEW,p,4,UINT32_MAX,4);
    request(R5_INVALID_ALIGNMENT,R5_NEW,p,4,1,2);
    request(R5_INVALID_ALIGNMENT,R5_NEW,p,4,1,6);
    struct rlimit lim;
    CHECK(getrlimit(RLIMIT_AS,&lim)==0);
    struct rlimit bounded=lim;
    if (bounded.rlim_cur>64u*1024*1024) bounded.rlim_cur=64u*1024*1024;
    CHECK(setrlimit(RLIMIT_AS,&bounded)==0);
    request(R5_OUT_OF_MEMORY,R5_NEW,p,1,128u*1024*1024,1);
    CHECK(setrlimit(RLIMIT_AS,&lim)==0);
    CHECK(request(R5_OK,R5_USAGE,p,0,0,0)==0);
    request(R5_OK,R5_CLOSE,p,0,0,0);
    pid_t child=fork();
    CHECK(child>=0);
    if (!child) {
        request(R5_STALE_RESOURCE,R5_LEN,0,0,0,0);
        aura_r5(R5_ABORT,0,0,0,0,0);
        _exit(1);
    }
    int status=0;
    CHECK(waitpid(child,&status,0)==child && WIFEXITED(status));
    CHECK(WEXITSTATUS(status)==128+R5_STALE_RESOURCE);
    puts("size, alignment, overflow, provider refusal and kernel ENOMEM: OK");
}

int main(void) {
    heap_growth();
    partial_initialization();
    fixed_pool();
    arena();
    ranges();
    provider_failures();
    return 0;
}
