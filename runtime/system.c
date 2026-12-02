/* Linux x86-64 system profile. Numerical addresses are observations. Only a
   live resource and a derived capability authorize a memory transaction. */
#define _GNU_SOURCE
#include "system.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error "system/1 requires Linux x86-64 LP64"
#endif

typedef uint32_t W;
enum { MAX_ALIGNMENT=4096 };
enum backing { LOCAL, IMPORTED, MAPPING, MMIO_RANGE, DMA_BUFFER, RETIRED_MAPPING };
enum view_kind { POINTER, ADDRESS };
typedef struct {
    W id, size, writable, space, device, width, access, ticket, count;
    enum backing kind;
    unsigned char *base;
    uint64_t bus;
} Region;
typedef struct { W id, region, offset, width, writable, space; enum view_kind kind; } View;
typedef struct { W id, device, callback, masked; } Irq;
typedef struct { W id, read, write; int fd; } File;

/* Checked handles cannot cross a task boundary; monotone process-wide IDs also
   distinguish values allocated by different worker threads. Hardware-key
   exclusion is process-wide even when callers have separate registries. */
static atomic_uint serial=16;
typedef struct Claim {
    W id,key;
    struct Claim *global_next,*local_next;
} Claim;
static pthread_mutex_t device_lock=PTHREAD_MUTEX_INITIALIZER;
static Claim *claimed;
static _Thread_local Claim *local_claims;
static _Thread_local W status,os_errno,in_irq,irq_fault;
typedef struct { void *rows; size_t capacity; } Table;
static _Thread_local Table region_table,view_table,irq_table,file_table;
#define regions ((Region *)region_table.rows)
#define views ((View *)view_table.rows)
#define irqs ((Irq *)irq_table.rows)
#define files ((File *)file_table.rows)

static W bad(W code) { status=code; return 0; }
/* No address of a metadata row escapes the operation. External handles stay
   valid across realloc and never identify a reused slot. */
static void *grow(Table *t,size_t width) {
    size_t old=t->capacity;
    if (old>SIZE_MAX/width/2) { bad(S_LIMIT); return NULL; }
    size_t next=old ? old*2 : 8;
    unsigned char *p=realloc(t->rows,next*width);
    if (!p) { os_errno=ENOMEM; bad(S_LINUX_ERROR); return NULL; }
    memset(p+old*width,0,(next-old)*width);
    t->rows=p;
    t->capacity=next;
    return p+old*width;
}
static void retire(Table *t) {
    free(t->rows);
    *t=(Table){0};
}
static W fresh(void) {
    W n=atomic_load_explicit(&serial,memory_order_relaxed);
    do {
        if (n==UINT32_MAX) return bad(S_LIMIT);
    } while (!atomic_compare_exchange_weak_explicit(&serial,&n,n+1,memory_order_relaxed,memory_order_relaxed));
    return n;
}
static long linux6(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),
                     "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory","cc");
    return result;
}
static int failed(long value) {
    if ((unsigned long)value < (unsigned long)-4095L) return 0;
    os_errno=(W)-value;
    bad(S_LINUX_ERROR);
    return 1;
}
static int alignment(W n) { return n && n<=MAX_ALIGNMENT && !(n&(n-1)); }
static int width_ok(W n) { return n==1 || n==2 || n==4; }
static int span(W size,W offset,W length) { return offset<=size && length<=size-offset; }
static Region *find_region(W id) {
    if (id) for (size_t i=0;i<region_table.capacity;i++)
        if (regions[i].id==id && regions[i].kind!=RETIRED_MAPPING) return &regions[i];
    bad(S_STALE); return NULL;
}
static Region *region_slot(void) {
    for (size_t i=0;i<region_table.capacity;i++) if (!regions[i].id) return &regions[i];
    return grow(&region_table,sizeof(Region));
}
static void expire_views(W owner) {
    for (size_t i=0;i<view_table.capacity;i++) if (views[i].region==owner) views[i].id=0;
}
static int is_raw(Region *r) { return r->kind==LOCAL || r->kind==IMPORTED || r->kind==MAPPING; }
static W allocate(enum backing kind,W bytes,W align) {
    if (!alignment(align)) return bad(S_ALIGNMENT);
    if (!bytes) return bad(S_BOUNDS);
    Region *r=region_slot();
    if (!r) return 0;
    W id=fresh();
    if (!id) return 0;
    long addr=linux6(SYS_mmap,0,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (failed(addr)) return 0;
    *r=(Region){.id=id,.size=bytes,.writable=1,.space=S_PROCESS,.kind=kind,.base=(unsigned char *)addr};
    return id;
}
W aura_r7_region(void *base,W bytes,W align,W writable,W space) {
    status=S_OK; os_errno=0;
    if (in_irq) { irq_fault=1; return bad(S_IRQ_CONTEXT); }
    if (!base) return bad(S_NULL_POINTER);
    if (!alignment(align) || (uintptr_t)base%align) return bad(S_ALIGNMENT);
    if ((space!=S_PROCESS && space!=S_EXTERNAL) || writable>1) return bad(S_PERMISSION);
    if (!bytes || UINTPTR_MAX-(uintptr_t)base<bytes) return bad(S_BOUNDS);
    uintptr_t start=(uintptr_t)base;
    for (size_t i=0;i<region_table.capacity;i++) {
        Region *old=&regions[i];
        uintptr_t prior=(uintptr_t)old->base;
        if (old->id && start<prior+old->size && prior<start+bytes) return bad(S_PROVENANCE);
    }
    Region *r=region_slot();
    if (!r) return 0;
    W id=fresh();
    if (!id) return 0;
    *r=(Region){.id=id,.size=bytes,.writable=writable,.space=space,.kind=IMPORTED,.base=base};
    return id;
}
static W destroy(Region *r) {
    if (r->ticket) return bad(S_DEVICE_OWNS);
    if (r->kind!=IMPORTED && failed(linux6(SYS_munmap,(long)r->base,r->size,0,0,0,0))) {
        expire_views(r->id);
        r->kind=RETIRED_MAPPING;
        return 0;
    }
    expire_views(r->id);
    *r=(Region){0};
    return 1;
}
static View *find_view(W id,enum view_kind kind) {
    if (!id) { bad(S_NULL_POINTER); return NULL; }
    for (size_t i=0;i<view_table.capacity;i++) if (views[i].id==id) {
        if (views[i].kind!=kind) { bad(S_PROVENANCE); return NULL; }
        return &views[i];
    }
    bad(S_STALE); return NULL;
}
static W make_view(Region *r,W offset,W width,W writable,W space,enum view_kind kind) {
    if (!width_ok(width)) return bad(S_TYPE);
    if (writable>r->writable) return bad(S_PERMISSION);
    if (offset>r->size) return bad(S_BOUNDS);
    if (((uintptr_t)r->base+offset)%width) return bad(S_ALIGNMENT);
    /* Reuse an identical live derived capability, including its access mode. */
    View *slot=NULL;
    for (size_t i=0;i<view_table.capacity;i++) {
        View *v=&views[i];
        if (!v->id) { if (!slot) slot=v; continue; }
        if (v->region==r->id && v->kind==kind && v->offset==offset && v->width==width &&
            v->writable==writable && v->space==space) return v->id;
    }
    if (!slot) slot=grow(&view_table,sizeof(View));
    if (!slot) return 0;
    W id=fresh();
    if (id) *slot=(View){id,r->id,offset,width,writable,space,kind};
    return id;
}
static void *pointer_access(W id,W bytes,W align,W writable,W exact) {
    View *v=find_view(id,POINTER);
    if (!v) return NULL;
    Region *r=find_region(v->region);
    if (!r) return NULL;
    if (!is_raw(r) || (v->space!=S_PROCESS && v->space!=S_EXTERNAL)) { bad(S_SPACE_MISMATCH); return NULL; }
    if (exact && v->width!=exact) { bad(S_TYPE); return NULL; }
    if (writable>v->writable) { bad(S_PERMISSION); return NULL; }
    if (!span(r->size,v->offset,bytes)) { bad(S_BOUNDS); return NULL; }
    if (!alignment(align) || ((uintptr_t)r->base+v->offset)%align) { bad(S_ALIGNMENT); return NULL; }
    return r->base+v->offset;
}
void *aura_r7_borrow(W id,W bytes,W align,W writable) {
    status=S_OK; os_errno=0;
    if (in_irq) { irq_fault=1; bad(S_IRQ_CONTEXT); return NULL; }
    return pointer_access(id,bytes,align,writable,0);
}
static W pointer_op(W op,W a,W b,W c,W d) {
    if (op==S_NULL) return 0;
    if (op==S_PTR || op==S_FROM) {
        Region *r=find_region(a);
        if (!r) return 0;
        if (!is_raw(r)) return bad(S_SPACE_MISMATCH);
        if (op==S_PTR) return make_view(r,b,c,d,r->space,POINTER);
        View *address=find_view(b,ADDRESS);
        if (!address) return 0;
        if (address->region!=a) return bad(S_PROVENANCE);
        if (d>address->writable) return bad(S_PERMISSION);
        return make_view(r,address->offset,c,d,address->space,POINTER);
    }
    if (op==S_LOAD || op==S_STORE) {
        if (!width_ok(b)) return bad(S_TYPE);
        unsigned char *p=pointer_access(a,b,b,op==S_STORE,b);
        if (!p) return 0;
        if (op==S_STORE) {
            if ((b==1 && c>UINT8_MAX) || (b==2 && c>UINT16_MAX)) return bad(S_OVERFLOW);
            memcpy(p,&c,b);
            return 1;
        }
        W result=0;
        memcpy(&result,p,b);
        return result;
    }
    View *v=find_view(a,(op==S_ADDR_LO || op==S_ADDR_HI || op==S_SPACE) ? ADDRESS : POINTER);
    if (!v) return 0;
    Region *r=find_region(v->region);
    if (!r) return 0;
    if (op==S_ADD) {
        if (c>1) return bad(S_TYPE);
        uint64_t bytes=(uint64_t)b*v->width;
        uintptr_t base=(uintptr_t)r->base+v->offset;
        if ((!c && bytes>UINTPTR_MAX-base) || (c && bytes>base)) return bad(S_OVERFLOW);
        if (c ? bytes>v->offset : bytes>r->size-v->offset) return bad(S_BOUNDS);
        return make_view(r,c ? v->offset-(W)bytes : v->offset+(W)bytes,v->width,v->writable,v->space,POINTER);
    }
    if (op==S_CAST) {
        if (c>v->writable) return bad(S_PERMISSION);
        return make_view(r,v->offset,b,c,v->space,POINTER);
    }
    if (op==S_ADDRESS) return make_view(r,v->offset,v->width,v->writable,v->space,ADDRESS);
    if (op==S_SPACE) {
        if (v->space==b) return a;
        if (r->kind!=IMPORTED || r->space!=S_EXTERNAL || v->space!=S_EXTERNAL || b!=S_PROCESS)
            return bad(S_SPACE_MISMATCH);
        return make_view(r,v->offset,v->width,v->writable,b,ADDRESS);
    }
    uint64_t value=v->space==S_DEVICE_SPACE ? r->bus+v->offset : (uintptr_t)r->base+v->offset;
    return op==S_ADDR_HI ? (W)(value>>32) : (W)value;
}

static W claim_device(W key) {
    if (!key) return bad(S_BOUNDS);
    pthread_mutex_lock(&device_lock);
    for (Claim *c=claimed;c;c=c->global_next) if (c->key==key) {
        pthread_mutex_unlock(&device_lock);
        return bad(S_DRIVER_BUSY);
    }
    Claim *c=malloc(sizeof(*c));
    W id=0;
    if (!c) { os_errno=ENOMEM; bad(S_LINUX_ERROR); }
    else if ((id=fresh())) {
        *c=(Claim){id,key,claimed,local_claims};
        claimed=local_claims=c;
    } else free(c);
    pthread_mutex_unlock(&device_lock);
    return id;
}
static W release_device(W id,Claim **local) {
    for (size_t i=0;i<region_table.capacity;i++) if (regions[i].id && regions[i].device==id) return bad(S_LIVE);
    for (size_t i=0;i<irq_table.capacity;i++) if (irqs[i].id && irqs[i].device==id) return bad(S_LIVE);
    Claim *victim=*local;
    pthread_mutex_lock(&device_lock);
    Claim **p=&claimed;
    while (*p && *p!=victim) p=&(*p)->global_next;
    if (!*p) { pthread_mutex_unlock(&device_lock); return bad(S_STALE); }
    *p=victim->global_next;
    *local=victim->local_next;
    pthread_mutex_unlock(&device_lock);
    free(victim);
    return 1;
}
static W device_op(W op,W device,W bytes,W width,W access) {
    Claim **local=&local_claims;
    while (*local && (*local)->id!=device) local=&(*local)->local_next;
    if (!*local) return bad(S_STALE);
    if (op==S_RELEASE) return release_device(device,local);
    if (op==S_IRQ) {
        if (!bytes) return bad(S_TYPE); /* bytes operand carries the handler ID here */
        Irq *slot=NULL;
        for (size_t i=0;i<irq_table.capacity;i++) if (!irqs[i].id) { slot=&irqs[i]; break; }
        if (!slot) slot=grow(&irq_table,sizeof(Irq));
        if (!slot) return 0;
        W id=fresh();
        if (id) *slot=(Irq){id,device,bytes,1};
        return id;
    }
    if (op==S_MMIO && (!width_ok(width) || bytes%width || access<1 || access>4)) return bad(S_MMIO_WIDTH);
    W id=allocate(op==S_MMIO ? MMIO_RANGE : DMA_BUFFER,bytes,width);
    if (!id) return 0;
    Region *r=find_region(id);
    r->device=device;
    r->space=S_DEVICE_SPACE;
    r->width=width;
    r->access=access;
    /* Each fresh U32 ID reserves a distinct 4 GiB simulated IOVA window.
       Region size and offset are checked U32 in the system/1 ABI. */
    r->bus=(uint64_t)id<<32;
    return id;
}
static W volatile_read(const volatile void *p,W width) {
    if (width==1) return *(const volatile uint8_t *)p;
    if (width==2) return *(const volatile uint16_t *)p;
    return *(const volatile uint32_t *)p;
}
static void volatile_write(volatile void *p,W width,W value) {
    if (width==1) *(volatile uint8_t *)p=(uint8_t)value;
    else if (width==2) *(volatile uint16_t *)p=(uint16_t)value;
    else *(volatile uint32_t *)p=value;
}
static W access_mmio(W op,Region *r,W offset,W width,W value) {
    if (r->kind!=MMIO_RANGE) return bad(S_SPACE_MISMATCH);
    if (op==S_MCLOSE) return destroy(r);
    if (op==S_MCOUNT) return r->count;
    if (width!=r->width) return bad(S_MMIO_WIDTH);
    if (offset%width) return bad(S_ALIGNMENT);
    if (!span(r->size,offset,width)) return bad(S_BOUNDS);
    if ((op==S_MREAD && r->access==3) || (op==S_MWRITE && r->access==2)) return bad(S_PERMISSION);
    if (op==S_MWRITE && ((width==1 && value>UINT8_MAX) || (width==2 && value>UINT16_MAX))) return bad(S_OVERFLOW);
    if (r->count==UINT32_MAX) return bad(S_LIMIT);
    unsigned char *address=r->base+offset;
    ++r->count;
    atomic_thread_fence(memory_order_seq_cst);
    W out=1;
    if (op==S_MREAD) {
        out=volatile_read(address,width);
        /* Test-device side effect. The driver issued exactly one bus read.
           Clearing private backing memory models what a real register does. */
        if (r->access==4) memset(address,0,width);
    } else volatile_write(address,width,value);
    atomic_thread_fence(memory_order_seq_cst);
    return out;
}
static W dma_op(W op,Region *r,W b,W width,W value) {
    if (r->kind!=DMA_BUFFER) return bad(S_SPACE_MISMATCH);
    if (op==S_DACK) {
        if (!r->ticket || r->ticket!=b) return bad(S_STALE_TICKET);
        atomic_thread_fence(memory_order_acquire);
        if (failed(linux6(SYS_munlock,(long)r->base,r->size,0,0,0,0))) return 0;
        r->ticket=0;
        return 1;
    }
    if (op==S_DBUS) return make_view(r,0,1,0,S_DEVICE_SPACE,ADDRESS);
    if (r->ticket) return bad(S_DEVICE_OWNS);
    if (op==S_DSTART) {
        W ticket=fresh();
        if (!ticket || failed(linux6(SYS_mlock,(long)r->base,r->size,0,0,0,0))) return 0;
        atomic_thread_fence(memory_order_release);
        r->ticket=ticket;
        return ticket;
    }
    if (op==S_DFREE) return destroy(r);
    if (!width_ok(width)) return bad(S_TYPE);
    if (b%width) return bad(S_ALIGNMENT);
    if (!span(r->size,b,width)) return bad(S_BOUNDS);
    if (op==S_DSTORE) {
        if ((width==1 && value>UINT8_MAX) || (width==2 && value>UINT16_MAX)) return bad(S_OVERFLOW);
        memcpy(r->base+b,&value,width);
        return 1;
    }
    W out=0;
    memcpy(&out,r->base+b,width);
    return out;
}
static W interrupt_op(W op,W id,W value) {
    Irq *irq=NULL;
    for (size_t i=0;id && i<irq_table.capacity;i++) if (irqs[i].id==id) { irq=&irqs[i]; break; }
    if (!irq) return bad(S_STALE);
    if (op==S_IEND) { *irq=(Irq){0}; return 1; }
    if (op==S_MASK) {
        if (value>1) return bad(S_TYPE);
        irq->masked=value;
        return 1;
    }
    if (irq->masked) return bad(S_IRQ_MASKED);
    in_irq=1;
    irq_fault=0;
    W result=aura_r7_interrupt(irq->callback,value);
    in_irq=0;
    if (irq_fault) return bad(S_IRQ_CONTEXT);
    return result;
}
static W sys_open(W op,W ptr,W bytes,W mode) {
    File *slot=NULL;
    for (size_t i=0;i<file_table.capacity;i++) if (!files[i].id) { slot=&files[i]; break; }
    if (!slot) slot=grow(&file_table,sizeof(File));
    if (!slot) return 0;
    W id=fresh();
    if (!id) return 0;
    long fd;
    if (op==S_TMP) fd=linux6(SYS_memfd_create,(long)"aura-r7",MFD_CLOEXEC,0,0,0,0);
    else {
        if ((mode!=1 && mode!=2) || !bytes || bytes>255) return bad(S_PERMISSION);
        unsigned char *src=pointer_access(ptr,bytes,1,0,1);
        if (!src) return 0;
        char name[256];
        memcpy(name,src,bytes);
        name[bytes]='\0';
        if (memchr(name,'\0',bytes) || memchr(name,'/',bytes) || !strcmp(name,".") || !strcmp(name,".."))
            return bad(S_PERMISSION);
        int flags=O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY;
        flags|=mode==1 ? O_RDONLY : O_CREAT|O_EXCL|O_WRONLY;
        fd=linux6(SYS_openat,AT_FDCWD,(long)name,flags,0600,0,0);
        if (!failed(fd)) {
            struct stat st;
            if (failed(linux6(SYS_fstat,fd,(long)&st,0,0,0,0)) || !S_ISREG(st.st_mode)) {
                (void)linux6(SYS_close,fd,0,0,0,0,0);
                return status==S_OK ? bad(S_PERMISSION) : 0;
            }
        }
    }
    if (failed(fd)) return 0;
    *slot=(File){id,op==S_TMP || mode==1,op==S_TMP || mode==2,(int)fd};
    return id;
}
static W sys_file(W op,W id,W ptr,W bytes) {
    File *f=NULL;
    for (size_t i=0;id && i<file_table.capacity;i++) if (files[i].id==id) { f=&files[i]; break; }
    if (!f && !(op==S_WRITE && (id==1 || id==2))) return bad(S_STALE);
    long fd=f ? f->fd : (int)id, result;
    if (op==S_CLOSE) {
        result=linux6(SYS_close,fd,0,0,0,0,0);
        /* Linux releases the descriptor even on a later close/writeback error. */
        *f=(File){0};
        return failed(result) ? 0 : 1;
    }
    if (op==S_FDSEEK) {
        result=linux6(SYS_lseek,fd,0,0,0,0,0);
        return failed(result) ? 0 : 1;
    }
    if (f && !(op==S_READ ? f->read : f->write)) return bad(S_PERMISSION);
    unsigned char *p=pointer_access(ptr,bytes,1,op==S_READ,1);
    if (!p) return 0;
    result=linux6(op==S_READ ? SYS_read : SYS_write,fd,(long)p,bytes,0,0,0);
    return failed(result) ? 0 : (W)result;
}
static W shutdown_check(void) {
    W first_errno=0;
    for (size_t i=0;i<region_table.capacity;i++) {
        Region *r=&regions[i];
        if (r->kind==RETIRED_MAPPING && !destroy(r) && !first_errno) first_errno=os_errno;
    }
    if (first_errno) { os_errno=first_errno; return bad(S_LINUX_ERROR); }
    for (size_t i=0;i<region_table.capacity;i++) if (regions[i].id) return bad(S_LIVE);
    if (local_claims) return bad(S_LIVE);
    for (size_t i=0;i<file_table.capacity;i++) if (files[i].id) return bad(S_LIVE);
    retire(&region_table); retire(&view_table); retire(&file_table); retire(&irq_table);
    return 1;
}
static _Noreturn void terminate(W code) {
    (void)linux6(SYS_exit_group,code,0,0,0,0,0);
    __builtin_trap();
}
_Noreturn void aura_r7_trap(void) { terminate(128+(status ? status : S_INVALID_OP)); }

W aura_r7(W op,W a,W b,W c,W d,W e) {
    (void)e;
    if (op==S_STATUS) return status;
    if (op==S_ERRNO) return os_errno;
    status=S_OK; os_errno=0;
    if (in_irq && op!=S_FENCE && op!=S_MREAD && op!=S_MWRITE) {
        irq_fault=1;
        return bad(S_IRQ_CONTEXT);
    }
    Region *r;
    switch (op) {
    case S_OBJECT: return allocate(LOCAL,a,b);
    case S_MAP: return allocate(MAPPING,a,4096);
    case S_FREE: case S_UNMAP: case S_MOVE:
        r=find_region(a);
        if (!r) return 0;
        if (op==S_MOVE) {
            if (!is_raw(r)) return bad(S_PERMISSION);
            W id=fresh();
            if (id) { expire_views(a); r->id=id; }
            return id;
        }
        if ((op==S_UNMAP && r->kind!=MAPPING) ||
            (op==S_FREE && r->kind!=LOCAL && r->kind!=IMPORTED)) return bad(S_SPACE_MISMATCH);
        return destroy(r);
    case S_PTR: case S_ADD: case S_CAST: case S_LOAD: case S_STORE: case S_ADDRESS:
    case S_FROM: case S_NULL: case S_ADDR_LO: case S_ADDR_HI: case S_SPACE:
        return pointer_op(op,a,b,c,d);
    case S_OPEN: case S_TMP: return sys_open(op,a,b,c);
    case S_READ: case S_WRITE: case S_CLOSE: case S_FDSEEK: return sys_file(op,a,b,c);
    case S_PID: case S_PPID: {
        long pid=linux6(op==S_PID ? SYS_getpid : SYS_getppid,0,0,0,0,0,0);
        return failed(pid) ? 0 : (W)pid;
    }
    case S_EXIT:
        if (a>255) return bad(S_OVERFLOW);
        if (!shutdown_check()) return 0;
        terminate(a);
    case S_DEVICE: return claim_device(a);
    case S_RELEASE: case S_MMIO: case S_DMA: case S_IRQ: return device_op(op,a,b,c,d);
    case S_MREAD: case S_MWRITE: case S_MCLOSE: case S_MCOUNT:
        r=find_region(a);
        return r ? access_mmio(op,r,b,c,d) : 0;
    case S_DSTART: case S_DACK: case S_DLOAD: case S_DSTORE: case S_DFREE: case S_DBUS:
        r=find_region(a);
        return r ? dma_op(op,r,b,c,d) : 0;
    case S_MASK: case S_DELIVER: case S_IEND: return interrupt_op(op,a,b);
    case S_FENCE: atomic_thread_fence(memory_order_seq_cst); return 1;
    case S_SHUTDOWN: return shutdown_check();
    default: return bad(S_INVALID_OP);
    }
}
