#include "../../runtime/system.h"
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t W;
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"line %d: %s\n",__LINE__,#c); exit(1); } } while (0)
static W call(W expected,W op,W a,W b,W c,W d) {
    W value=aura_r7(op,a,b,c,d,0);
    W got=aura_r7(S_STATUS,0,0,0,0,0);
    if (got!=expected) { fprintf(stderr,"op=%u expected=%u observed=%u\n",op,expected,got); exit(1); }
    return value;
}
#define OK(op,a,b,c,d) call(S_OK,op,a,b,c,d)
static void observe(const char *name,W resource,W actual) {
    printf("%s %u %u\n",name,resource,actual);
}
static W interrupts;
W aura_r7_interrupt(W id,W number) {
    ++interrupts;
    if (id==2) call(S_IRQ_CONTEXT,S_OBJECT,4,4,0,0);
    return number+5;
}
static void memory(void) {
    W value[4]={3,4,5,6};
    W external=aura_r7_region(value,sizeof(value),4,1,S_EXTERNAL);
    CHECK(external);
    W p=OK(S_PTR,external,0,4,1), addr=OK(S_ADDRESS,p,0,0,0);
    W low=OK(S_ADDR_LO,addr,0,0,0), high=OK(S_ADDR_HI,addr,0,0,0);
    CHECK(((uint64_t)high<<32|low)==(uintptr_t)value);
    W vaddr=OK(S_SPACE,addr,S_PROCESS,0,0), round=OK(S_FROM,external,vaddr,4,1);
    W offset=OK(S_ADD,round,2,0,0);
    CHECK(OK(S_LOAD,offset,4,0,0)==5);
    CHECK(OK(S_STORE,offset,4,10,0) && value[2]==10);
    W before=OK(S_ADD,offset,1,1,0);
    CHECK(OK(S_LOAD,before,4,0,0)==4);
    W null=OK(S_NULL,0,0,0,0);
    call(S_NULL_POINTER,S_LOAD,null,4,0,0);
    observe("null",null,S_NULL_POINTER);
    call(S_TYPE,S_LOAD,p,2,0,0);
    observe("type",p,S_TYPE);
    call(S_ALIGNMENT,S_PTR,external,2,4,1);
    observe("alignment",external,S_ALIGNMENT);
    W ro=OK(S_CAST,offset,1,0,0);
    call(S_PERMISSION,S_STORE,ro,1,8,0);
    call(S_PERMISSION,S_CAST,ro,4,1,0);
    W roaddr=OK(S_ADDRESS,ro,0,0,0);
    call(S_PERMISSION,S_FROM,external,roaddr,1,1);
    W end=OK(S_ADD,p,4,0,0);
    call(S_BOUNDS,S_LOAD,end,4,0,0);
    call(S_BOUNDS,S_ADD,offset,UINT32_MAX,0,0);
    call(S_BOUNDS,S_ADD,p,1,1,0);
    W owner=OK(S_OBJECT,32,4,0,0);
    call(S_PROVENANCE,S_FROM,owner,addr,4,1);
    observe("provenance",owner,S_PROVENANCE);
    CHECK(!aura_r7_region(value+1,4,4,1,S_EXTERNAL) && aura_r7(S_STATUS,0,0,0,0,0)==S_PROVENANCE);
    call(S_SPACE_MISMATCH,S_SPACE,addr,S_PHYSICAL,0,0);
    observe("space",addr,S_SPACE_MISMATCH);
    W other=OK(S_PTR,owner,0,4,1), stale=OK(S_ADDRESS,other,0,0,0);
    W moved=OK(S_MOVE,owner,0,0,0);
    call(S_STALE,S_LOAD,other,4,0,0);
    call(S_STALE,S_FROM,moved,stale,4,1);
    W current=OK(S_PTR,moved,0,4,1);
    OK(S_FREE,moved,0,0,0);
    call(S_STALE,S_LOAD,current,4,0,0);
    observe("stale",current,S_STALE);
    uint32_t *native=aura_r7_borrow(p,16,4,1);
    CHECK(native==value); native[0]=77111;
    CHECK(OK(S_LOAD,p,4,0,0)==77111);
    CHECK(!aura_r7_borrow(ro,1,1,1) && aura_r7(S_STATUS,0,0,0,0,0)==S_PERMISSION);
    OK(S_FREE,external,0,0,0);
    call(S_STALE,S_LOAD,p,4,0,0);
    CHECK(value[0]==77111);
}
static W path_span(char *s,W *owner) {
    *owner=aura_r7_region(s,(W)strlen(s),1,0,S_PROCESS);
    CHECK(*owner);
    return OK(S_PTR,*owner,0,1,0);
}
static void file_io(void) {
    W region=OK(S_MAP,64,0,0,0), bytes=OK(S_PTR,region,0,1,1);
    char name[]="round-trip.bin", missing[]="absent", out[]="../outside";
    W path_region, ptr=path_span(name,&path_region);
    W write_fd=OK(S_OPEN,ptr,sizeof(name)-1,2,0);
    OK(S_STORE,bytes,1,97,0);
    CHECK(OK(S_WRITE,write_fd,bytes,1,0)==1);
    OK(S_CLOSE,write_fd,0,0,0);
    call(S_STALE,S_CLOSE,write_fd,0,0,0);
    W read_fd=OK(S_OPEN,ptr,sizeof(name)-1,1,0);
    OK(S_STORE,bytes,1,0,0);
    CHECK(OK(S_READ,read_fd,bytes,1,0)==1 && OK(S_LOAD,bytes,1,0,0)==97);
    CHECK(!OK(S_READ,read_fd,bytes,1,0));
    OK(S_CLOSE,read_fd,0,0,0);
    OK(S_FREE,path_region,0,0,0);
    ptr=path_span(missing,&path_region);
    call(S_LINUX_ERROR,S_OPEN,ptr,sizeof(missing)-1,1,0);
    W err=aura_r7(S_ERRNO,0,0,0,0,0);
    CHECK(err==ENOENT);
    observe("linux-enoent",ptr,err);
    OK(S_FREE,path_region,0,0,0);
    ptr=path_span(out,&path_region);
    call(S_PERMISSION,S_OPEN,ptr,sizeof(out)-1,1,0);
    OK(S_FREE,path_region,0,0,0);
    W tmp=OK(S_TMP,0,0,0,0);
    CHECK(OK(S_WRITE,tmp,bytes,1,0)==1 && OK(S_FDSEEK,tmp,0,0,0));
    CHECK(OK(S_READ,tmp,bytes,1,0)==1 && OK(S_LOAD,bytes,1,0,0)==97);
    OK(S_CLOSE,tmp,0,0,0);
    CHECK(OK(S_PID,0,0,0,0)>0 && OK(S_PPID,0,0,0,0)>0);
    OK(S_UNMAP,region,0,0,0);
    call(S_STALE,S_LOAD,bytes,1,0,0);
    call(S_INVALID_OP,999,0,0,0,0);
    observe("unknown-op",0,S_INVALID_OP);
}
static void *other_driver(void *param) {
    W key=*(W *)param;
    call(S_DRIVER_BUSY,S_DEVICE,key,0,0,0);
    return NULL;
}
static void devices_test(void) {
    W key=3, dev=OK(S_DEVICE,key,0,0,0);
    pthread_t thread;
    CHECK(!pthread_create(&thread,NULL,other_driver,&key));
    CHECK(!pthread_join(thread,NULL));
    W mmio=OK(S_MMIO,dev,16,4,4);
    call(S_LIVE,S_RELEASE,dev,0,0,0);
    OK(S_MWRITE,mmio,4,4,0xdecaf001);
    call(S_MMIO_WIDTH,S_MREAD,mmio,4,2,0);
    observe("mmio-width",mmio,S_MMIO_WIDTH);
    call(S_ALIGNMENT,S_MREAD,mmio,2,4,0);
    observe("mmio-alignment",mmio,S_ALIGNMENT);
    CHECK(OK(S_MCOUNT,mmio,0,0,0)==1);
    OK(S_FENCE,0,0,0,0);
    CHECK(OK(S_MREAD,mmio,4,4,0)==0xdecaf001);
    CHECK(OK(S_MREAD,mmio,4,4,0)==0 && OK(S_MCOUNT,mmio,0,0,0)==3);
    call(S_SPACE_MISMATCH,S_PTR,mmio,0,4,1);
    OK(S_MCLOSE,mmio,0,0,0);
    W ro=OK(S_MMIO,dev,4,2,2), wo=OK(S_MMIO,dev,4,1,3);
    call(S_PERMISSION,S_MWRITE,ro,0,2,1); call(S_PERMISSION,S_MREAD,wo,0,1,0);
    OK(S_MCLOSE,ro,0,0,0); OK(S_MCLOSE,wo,0,0,0);
    W dma=OK(S_DMA,dev,256,64,0), bus=OK(S_DBUS,dma,0,0,0);
    CHECK(OK(S_ADDR_HI,bus,0,0,0)!=0);
    call(S_SPACE_MISMATCH,S_SPACE,bus,S_PROCESS,0,0);
    OK(S_DSTORE,dma,0,4,0xf0012345);
    W ticket=OK(S_DSTART,dma,0,0,0);
    call(S_DEVICE_OWNS,S_DLOAD,dma,0,4,0);
    observe("dma-conflict",dma,S_DEVICE_OWNS);
    call(S_DEVICE_OWNS,S_DFREE,dma,0,0,0);
    observe("dma-release",dma,S_DEVICE_OWNS);
    call(S_STALE_TICKET,S_DACK,dma,ticket+1,0,0);
    OK(S_DACK,dma,ticket,0,0);
    CHECK(OK(S_DLOAD,dma,0,4,0)==0xf0012345);
    W ticket2=OK(S_DSTART,dma,0,0,0);
    CHECK(ticket2!=ticket);
    call(S_STALE_TICKET,S_DACK,dma,ticket,0,0);
    OK(S_DACK,dma,ticket2,0,0); OK(S_DFREE,dma,0,0,0);
    call(S_STALE,S_ADDR_HI,bus,0,0,0);
    W irq=OK(S_IRQ,dev,1,0,0);
    call(S_IRQ_MASKED,S_DELIVER,irq,7,0,0);
    CHECK(interrupts==0);
    OK(S_MASK,irq,0,0,0);
    CHECK(OK(S_DELIVER,irq,7,0,0)==12 && interrupts==1);
    OK(S_MASK,irq,1,0,0);
    call(S_IRQ_MASKED,S_DELIVER,irq,5,0,0);
    CHECK(interrupts==1);
    OK(S_IEND,irq,0,0,0);
    irq=OK(S_IRQ,dev,2,0,0);
    OK(S_MASK,irq,0,0,0);
    call(S_IRQ_CONTEXT,S_DELIVER,irq,0,0,0);
    observe("irq-context",irq,S_IRQ_CONTEXT);
    OK(S_IEND,irq,0,0,0); OK(S_RELEASE,dev,0,0,0);
}
int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"exit")) {
        OK(S_EXIT,43,0,0,0);
        return 99;
    }
    memory(); file_io(); devices_test();
    CHECK(OK(S_SHUTDOWN,0,0,0,0));
    puts("resources-closed 0 0");
    return 0;
}
