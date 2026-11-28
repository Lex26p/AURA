/* Private fault build. The production runtime has no fault injection API.
   On selected attempts, Linux receives an unavailable syscall number and
   returns ENOSYS without removing the actual mapping. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <sys/syscall.h>
enum { real_munmap_number=SYS_munmap };
static unsigned refusals, unmap_calls;
static long chosen_munmap_number(void) {
    ++unmap_calls;
    if (refusals) { --refusals; return -1; }
    return real_munmap_number;
}
#undef SYS_munmap
#define SYS_munmap chosen_munmap_number()
#include "../../runtime/system.c"

W aura_r7_interrupt(W function_id,W event) { (void)function_id; (void)event; return 0; }

static W call(W op,W a,W b,W c,W d) { return aura_r7(op,a,b,c,d,0); }
static W last_status(void) { return call(S_STATUS,0,0,0,0); }
static W last_errno(void) { return call(S_ERRNO,0,0,0,0); }

int main(void) {
    W region=call(S_MAP,4096,0,0,0);
    W ptr=call(S_PTR,region,0,1,1);
    W address=call(S_ADDRESS,ptr,0,0,0);
    uintptr_t low=call(S_ADDR_LO,address,0,0,0);
    uintptr_t base=low|((uintptr_t)call(S_ADDR_HI,address,0,0,0)<<32);
    unsigned char resident;
    assert(region && ptr && address && base);
    assert(call(S_STORE,ptr,1,11,0)==1);

    refusals=2;
    assert(!call(S_UNMAP,region,0,0,0) && last_status()==S_LINUX_ERROR && last_errno()==ENOSYS);
    assert(!call(S_PTR,region,0,1,1) && last_status()==S_STALE);
    assert(!call(S_LOAD,ptr,1,0,0) && last_status()==S_STALE);
    assert(!call(S_ADDR_LO,address,0,0,0) && last_status()==S_STALE);
    assert(!call(S_UNMAP,region,0,0,0) && last_status()==S_STALE);
    assert(!aura_r7_region((void *)base,1,1,1,S_PROCESS) && last_status()==S_PROVENANCE);
    assert(!call(S_SHUTDOWN,0,0,0,0) && last_status()==S_LINUX_ERROR && last_errno()==ENOSYS);
    assert(linux6(SYS_mincore,(long)base,4096,(long)&resident,0,0,0)==0);
    assert(call(S_SHUTDOWN,0,0,0,0)==1 && last_status()==S_OK && last_errno()==0);
    assert(linux6(SYS_mincore,(long)base,4096,(long)&resident,0,0,0)==-ENOMEM);
    assert(call(S_SHUTDOWN,0,0,0,0)==1 && unmap_calls==3);
    printf("{\"initialErrno\":%u,\"retryErrno\":%u,\"revoked\":true,"
           "\"kernelMappingReleased\":true,\"unmapCalls\":%u}\n",ENOSYS,ENOSYS,unmap_calls);
    return 0;
}
