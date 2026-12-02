/* Exercise growth through the public system/1 ABI, including distinct device address spaces. */
#include "../../runtime/system.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

uint32_t aura_r7_interrupt(uint32_t callback,uint32_t event) { return callback+event; }
static uint32_t call(uint32_t op,uint32_t a,uint32_t b,uint32_t c,uint32_t d) {
    uint32_t result=aura_r7(op,a,b,c,d,0);
    assert(aura_r7(S_STATUS,0,0,0,0,0)==S_OK);
    return result;
}

int main(void) {
    uint32_t regions[128],pointers[400],files[96],devices[65],irqs[65];
    for (unsigned i=0;i<128;i++) regions[i]=call(S_MAP,i ? 4 : 2097152,0,0,0);
    for (unsigned i=0;i<400;i++) {
        pointers[i]=call(S_PTR,regions[0],i*4,4,1);
        call(S_STORE,pointers[i],4,i+7,0);
    }
    for (unsigned i=0;i<96;i++) files[i]=call(S_TMP,0,0,0,0);
    for (unsigned i=0;i<65;i++) {
        devices[i]=call(S_DEVICE,i+1,0,0,0);
        irqs[i]=call(S_IRQ,devices[i],1,0,0);
    }
    uint32_t lo[2],hi[2],dma[2];
    for (unsigned i=0;i<2;i++) {
        dma[i]=call(S_DMA,devices[i],16,8,0);
        uint32_t address=call(S_DBUS,dma[i],0,0,0);
        lo[i]=call(S_ADDR_LO,address,0,0,0);
        hi[i]=call(S_ADDR_HI,address,0,0,0);
    }
    assert(hi[0]!=hi[1] || lo[0]!=lo[1]);
    for (unsigned i=0;i<2;i++) call(S_DFREE,dma[i],0,0,0);
    for (unsigned i=0;i<400;i++) assert(call(S_LOAD,pointers[i],4,0,0)==i+7);
    for (unsigned i=0;i<65;i++) {
        call(S_IEND,irqs[i],0,0,0);
        call(S_RELEASE,devices[i],0,0,0);
    }
    for (unsigned i=0;i<96;i++) call(S_CLOSE,files[i],0,0,0);
    for (unsigned i=0;i<128;i++) call(S_UNMAP,regions[i],0,0,0);
    uint32_t replacement=call(S_MAP,4,0,0,0);
    assert(replacement!=regions[0] && !aura_r7(S_LOAD,pointers[0],4,0,0,0));
    assert(aura_r7(S_STATUS,0,0,0,0,0)==S_STALE);
    call(S_UNMAP,replacement,0,0,0);
    assert(call(S_SHUTDOWN,0,0,0,0));
    puts("{\"regions\":128,\"pointers\":400,\"files\":96,\"devices\":65,\"interrupts\":65,"
         "\"mappedBytes\":2097152,\"dmaWindowsDistinct\":true,\"staleRejected\":true}");
}
