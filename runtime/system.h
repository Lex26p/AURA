#ifndef AURA_CORE1_SYSTEM_H
#define AURA_CORE1_SYSTEM_H
#include <stdint.h>

/* Checked system/1 bridge. Operands not listed must be zero in generated code.
   Handle values are capabilities and never native addresses. Size and offset
   operands are in bytes unless the operation says elements. */
enum aura_system_op {
    S_STATUS=0, S_ERRNO=1,
    S_OBJECT=2,      /* (byteCount,alignment) -> zeroed process region */
    S_FREE=3,        /* (region), expires every derived pointer */
    S_MOVE=4,        /* (region) -> fresh region, expires old pointers */
    S_PTR=5,         /* (region,byteOffset,width,write) -> pointer */
    S_ADD=6,         /* (ptr,elementCount,subtract) -> pointer */
    S_CAST=7,        /* (ptr,newWidth,write) -> pointer, rights may narrow */
    S_LOAD=8,        /* (ptr,expectedWidth) -> U32 */
    S_STORE=9,       /* (ptr,expectedWidth,value) */
    S_ADDRESS=10,    /* (ptr) -> provenance-bearing address token */
    S_FROM=11,       /* (region,addressToken,width,write) -> pointer */
    S_NULL=12,       /* () -> null; isNull is a checked comparison to zero */
    S_MAP=13, S_UNMAP=14, /* (bytes) -> process region; (region) */
    S_OPEN=15,       /* (pathPtr,pathBytes,mode), mode 1 read, 2 exclusive create/write */
    S_READ=16, S_WRITE=17, /* (fdHandle,ptr,count); write also accepts 1/2 */
    S_CLOSE=18, S_PID=19, S_EXIT=20, /* (fd), (), (U8) */
    S_DEVICE=21, S_RELEASE=22, /* (hardwareKey) -> exclusive device, (device) */
    S_MMIO=23,       /* (device,bytes,width,access), access 1 R/W,2 RO,3 WO,4 read-clear R/W */
    S_MREAD=24, S_MWRITE=25, /* (range,byteOffset,width[,value]) */
    S_MCLOSE=26, S_MCOUNT=27, /* (range); (range) -> device transaction count */
    S_DMA=28,        /* (device,bytes,alignment) -> test DMA buffer */
    S_DSTART=29, S_DACK=30, /* (buf)->generation ticket; (buf,ticket) -> CPU ownership */
    S_DLOAD=31, S_DSTORE=32, /* (buf,byteOffset,width[,value]) */
    S_DFREE=33, S_DBUS=34, /* (buf); (buf) -> device address token */
    S_IRQ=35,        /* (device,checkedFunctionID) -> test event endpoint, initially masked */
    S_MASK=36, S_DELIVER=37, S_IEND=38, /* (irq,mask0or1); (irq,event)->result; (irq) */
    S_FENCE=39, S_SHUTDOWN=40, /* (), () -> all root obligations discharged */
    S_PPID=41, S_ADDR_LO=42, S_ADDR_HI=43, /* (); (addressToken)->word */
    S_SPACE=44,      /* (addr,space) -> same addr; enum S_PROCESS..S_EXTERNAL */
    S_FDSEEK=45,     /* (fd) -> seek to start, useful for update/temporary files */
    S_TMP=46         /* () -> anonymous seekable test file, open for read/write */
};
enum aura_system_space { S_PROCESS=1, S_PHYSICAL=2, S_DEVICE_SPACE=3, S_EXTERNAL=4 };
enum aura_system_status {
    S_OK=0,S_NULL_POINTER,S_TYPE,S_ALIGNMENT,S_PROVENANCE,S_STALE,S_SPACE_MISMATCH,
    S_BOUNDS,S_OVERFLOW,S_PERMISSION,S_LINUX_ERROR,S_MMIO_WIDTH,S_DEVICE_OWNS,
    S_STALE_TICKET,S_DRIVER_BUSY,S_IRQ_MASKED,S_IRQ_CONTEXT,S_LIMIT,S_LIVE,S_INVALID_OP
};
uint32_t aura_r7(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
void *aura_r7_borrow(uint32_t ptr,uint32_t size,uint32_t alignment,uint32_t writable);
/* Trusted, synchronous scoped ingress of an existing stack object or FFI span.
   S_FREE expires our record; storage belongs to the external caller. */
uint32_t aura_r7_region(void *base,uint32_t bytes,uint32_t alignment,uint32_t writable,uint32_t space);
uint32_t aura_r7_interrupt(uint32_t function_id,uint32_t event);
_Noreturn void aura_r7_trap(void);
#endif
