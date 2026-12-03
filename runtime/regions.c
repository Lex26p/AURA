/* memory-regions/1 Linux provider. The CJ1 caller chooses subregions, projects
   records, orchestrates nested cleanup and decides whether to retry or park. */
#include "regions.h"
#include <stddef.h>
#include <sys/stat.h>

#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error "memory-regions/1 requires Linux x86-64 LP64"
#endif

enum Kind { MAPPING=1, FILE_OWNER, VECTOR, LOCAL_BORROW };
enum State { LIVE=1, DEFERRED, REFUSED, UNCERTAIN, PARKED };
enum { FAIL_MAP=1, FAIL_RESIZE=2, FAIL_RELEASE=4, UNCERTAIN_RELEASE=8 };
typedef struct Resource Resource;
struct Resource {
    RWord id, generation, kind, state, rights, provider, bytes, alignment;
    RWord file_id, file_offset, device, inode, mappings, held, next_local;
    void *base;
    long fd;
    Resource *next_release;
};
typedef struct Block {
    struct Block *next;
    Resource rows[24];
} Block;
typedef struct { void *base; RWord length, capacity; } RegionVec;
static Block first;
static RWord next_id, last_errno, vec_provider;
static Resource *queue_head, *queue_tail;
static long kernel(long nr,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(nr),"D"(a),"S"(b),"d"(c),
                     "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return result;
}
static int failed(long value) { return (unsigned long)value>=(unsigned long)-4095; }
static RWord linux_error(long value) {
    last_errno=(RWord)-value;
    return value==-12 ? R_OOM : R_LINUX;
}
static void invariant_failure(void) {
    kernel(231,76,0,0,0,0,0);
    __builtin_trap();
}
static Resource *lookup(RWord id) {
    if (!id) return NULL;
    for (Block *b=&first;b;b=b->next)
        for (size_t i=0;i<24;i++) if (b->rows[i].id==id) return b->rows+i;
    return NULL;
}
static Resource *entry(void) {
    if (next_id==UINT64_MAX) return NULL;
    Block *b=&first;
    for (;;) {
        for (size_t i=0;i<24;i++) if (!b->rows[i].id) return b->rows+i;
        if (!b->next) {
            long p=kernel(9,0,sizeof(Block),3,0x22,-1,0);
            if (failed(p)) { linux_error(p); return NULL; }
            b->next=(Block*)p;
        }
        b=b->next;
    }
}
static RWord active(Resource *r,RWord kind) {
    if (!r || r->state!=LIVE) return R_STALE;
    if (r->kind!=kind) return R_TYPE;
    return R_OK;
}
static RWord issue(RWord *out,Resource *r,RWord kind,RWord rights,RWord provider) {
    r->id=++next_id;
    r->generation=1;
    r->kind=kind;
    r->state=LIVE;
    r->rights=rights;
    r->provider=provider;
    *out=r->id;
    return R_OK;
}
static int valid_rights(RWord rights) { return rights==1 || rights==3; }
static RWord check_size(RWord size,RWord align) {
    if (!size) return R_INVALID_SIZE;
    if (size>PTRDIFF_MAX) return R_OVERFLOW;
    if (!align || align>4096 || (align & (align-1))) return R_ALIGNMENT;
    return R_OK;
}
static RWord file_stat(Resource *file,struct stat *s) {
    long v=kernel(5,file->fd,(long)s,0,0,0,0);
    if (failed(v)) return linux_error(v);
    if (!S_ISREG(s->st_mode) || s->st_size<0) return R_TYPE;
    return R_OK;
}
/* File-backed views with distinct virtual addresses can cover the same bytes.
   Pending and quarantined releases still own their intervals. */
static RWord backing_rights(const Resource *except,const struct stat *s,RWord off,RWord n,RWord rights) {
    for (Block *b=&first;b;b=b->next) for (size_t i=0;i<24;i++) {
        Resource *r=b->rows+i;
        if (r!=except && r->file_id && r->device==(RWord)s->st_dev && r->inode==(RWord)s->st_ino &&
            ((rights|r->rights)&2) && off<r->file_offset+r->bytes && r->file_offset<off+n)
            return R_BORROWED;
    }
    return R_OK;
}
static RWord open_file(RWord *dest,const unsigned char *path,RWord length,
                       RWord rights,RWord provider,RWord capacity) {
    if (*dest) return R_BUSY;
    if (!valid_rights(rights)) return R_PERMISSION;
    if (length>capacity || length>255 || !length) return R_BOUNDS;
    if (provider>15) return R_TYPE;
    char name[256];
    for (RWord i=0;i<length;i++) {
        if (!path[i] || path[i]=='/') return R_PERMISSION;
        name[i]=(char)path[i];
    }
    if ((length==1 && name[0]=='.') || (length==2 && name[0]=='.' && name[1]=='.')) return R_PERMISSION;
    name[length]=0;
    Resource *r=entry();
    if (!r) return R_OOM;
    /* O_CLOEXEC | O_NOFOLLOW, existing file in the ambient working directory. */
    long fd=kernel(257,-100,(long)name,0xa0000|(rights==3?2:0),0,0,0);
    if (failed(fd)) return linux_error(fd);
    r->fd=fd;
    return issue(dest,r,FILE_OWNER,rights,provider);
}
static RWord map_region(RWord *dest,Resource *file,RWord size,RWord align,RWord rights,
                        RWord offset,RWord provider) {
    if (*dest) return R_BUSY;
    RWord status=check_size(size,align);
    struct stat file_info={0};
    if (status) return status;
    if (!valid_rights(rights)) return R_PERMISSION;
    if (provider>15) return R_TYPE;
    if (file) {
        status=active(file,FILE_OWNER);
        if (status) return status;
        if ((rights & file->rights)!=rights) return R_PERMISSION;
        if (offset%4096) return R_ALIGNMENT;
        if (offset>(RWord)PTRDIFF_MAX-size) return R_OVERFLOW;
        status=file_stat(file,&file_info);
        if (status) return status;
        RWord extent=(RWord)file_info.st_size;
        if (offset>extent || size>extent-offset) return R_BOUNDS;
        if ((status=backing_rights(NULL,&file_info,offset,size,rights))) return status;
    }
    if (provider & FAIL_MAP) return linux_error(-12);
    Resource *r=entry();
    if (!r) return R_OOM;
    long base=kernel(9,0,(long)size,(long)rights,file?1:0x22,file?file->fd:-1,(long)offset);
    if (failed(base)) return linux_error(base);
    r->base=(void*)base;
    r->bytes=size;
    r->alignment=align;
    if (file) {
        r->file_id=file->id;
        r->file_offset=offset;
        r->device=(RWord)file_info.st_dev;
        r->inode=(RWord)file_info.st_ino;
        file->mappings++;
    }
    return issue(dest,r,MAPPING,rights,provider);
}
static RWord resize(Resource *r,RWord size) {
    RWord status=active(r,MAPPING);
    if (status) return status;
    if ((status=check_size(size,r->alignment))) return status;
    if (r->generation==UINT64_MAX) return R_OVERFLOW;
    if (r->file_id) {
        Resource *f=lookup(r->file_id);
        if (!f) return R_STALE;
        struct stat info;
        if ((status=file_stat(f,&info))) return status;
        RWord extent=(RWord)info.st_size;
        if (r->file_offset>extent || size>extent-r->file_offset) return R_BOUNDS;
        if ((status=backing_rights(r,&info,r->file_offset,size,r->rights))) return status;
    }
    if (r->provider & FAIL_RESIZE) {
        r->provider &= ~FAIL_RESIZE;
        return linux_error(-12);
    }
    long base=kernel(25,(long)r->base,(long)r->bytes,(long)size,1,0,0);
    if (failed(base)) return linux_error(base);
    r->base=(void*)base;
    r->bytes=size;
    r->generation++;
    return R_OK;
}
static RWord span(Resource *r,RWord off,RWord bytes,RWord rights) {
    RWord status=active(r,MAPPING);
    if (status) return status;
    if (!valid_rights(rights) || (rights&r->rights)!=rights) return R_PERMISSION;
    if (off>UINT64_MAX-bytes) return R_OVERFLOW;
    if (off>r->bytes || bytes>r->bytes-off) return R_BOUNDS;
    return R_OK;
}
RWord aura_region_base(RWord id,RWord off,RWord bytes,RWord rights,void *out3) {
    Resource *r=lookup(id);
    RWord status=span(r,off,bytes,rights);
    if (!status) *(RegionView*)out3=(RegionView){(unsigned char*)r->base+off,bytes,id};
    return status;
}
void aura_region_moved(RWord id) {
    if (!id) return;
    Resource *r=lookup(id);
    if (!r || r->state!=LIVE || r->generation==UINT64_MAX) invariant_failure();
    r->generation++;
}
/* Never issue a second close(2) after an unconfirmed kernel response. A
   provider refusal before dispatch is different: the fd is definitely live. */
static RWord retire(Resource *r) {
    if (r->state==UNCERTAIN) return R_UNCERTAIN;
    if (r->kind==FILE_OWNER && r->mappings) {
        r->state=REFUSED;
        return R_PENDING;
    }
    if (r->provider&FAIL_RELEASE) {
        r->provider &= ~FAIL_RELEASE;
        r->state=REFUSED;
        return R_PENDING;
    }
    long result=r->kind==FILE_OWNER ? kernel(3,r->fd,0,0,0,0,0)
                                    : kernel(11,(long)r->base,(long)r->bytes,0,0,0,0);
    /* Linux can refuse to split a VMA before detach when metadata is scarce.
       All provider mappings are exclusively administered in this process. */
    if (r->kind!=FILE_OWNER && (result==-12 || result==-11)) {
        last_errno=(RWord)-result;
        r->state=REFUSED;
        return R_PENDING;
    }
    if (failed(result) || (r->provider&UNCERTAIN_RELEASE)) {
        last_errno=failed(result)?(RWord)-result:5;
        r->state=UNCERTAIN;
        return R_UNCERTAIN;
    }
    if (r->file_id) {
        Resource *f=lookup(r->file_id);
        if (!f || !f->mappings) invariant_failure();
        f->mappings--;
    }
    *r=(Resource){0};
    return R_OK;
}
static void enqueue(Resource *r) {
    r->next_release=NULL;
    if (queue_tail) queue_tail->next_release=r;
    else queue_head=r;
    queue_tail=r;
}
void aura_region_drop(RWord id) {
    if (!id) return;
    Resource *r=lookup(id);
    if (!r || r->state!=LIVE) invariant_failure();
    if (queue_head) r->state=DEFERRED;
    else if (retire(r)==R_OK) return;
    enqueue(r);
}
void aura_region_pending_drop(RWord id) {
    if (!id) return;
    Resource *r=lookup(id);
    if (!r || !r->held) invariant_failure();
    r->held=0;
    if (r!=queue_head) enqueue(r);
}
static RWord close_resource(RWord *owner,RWord *ticket) {
    if (*ticket) return R_BUSY;
    if (!*owner) return R_CONSUMED;
    Resource *r=lookup(*owner);
    if (!r || r->state!=LIVE) return R_STALE;
    if (r->kind!=FILE_OWNER && r->kind!=MAPPING) return R_TYPE;
    if (r->kind==FILE_OWNER && r->mappings) return R_BORROWED;
    RWord status=retire(r);
    if (status) { *ticket=*owner; r->held=1; }
    *owner=0;
    return status;
}
static RWord collect(RWord *ticket) {
    if (*ticket || (queue_head && queue_head->held)) return R_BUSY;
    if (!queue_head) return R_OK;
    queue_head->held=1;
    *ticket=queue_head->id;
    return queue_head->state==UNCERTAIN?R_UNCERTAIN:R_PENDING;
}
static RWord retry(RWord *ticket) {
    if (!*ticket) return R_CONSUMED;
    Resource *r=lookup(*ticket);
    if (!r || !r->held) return R_STALE;
    for (;;) {
        /* Automatic field order can place the fd before one of its mappings.
           If the dependent mapping is already submitted, retire it first. */
        if (r==queue_head && r->kind==FILE_OWNER && r->mappings) {
            Resource *previous=r;
            while (previous->next_release && previous->next_release->file_id!=r->id)
                previous=previous->next_release;
            Resource *child=previous->next_release;
            if (child) {
                previous->next_release=child->next_release;
                if (child==queue_tail) queue_tail=previous;
                child->next_release=r;
                queue_head=child;
                r->held=0;
                r=child;
            }
        }
        Resource *next=r->next_release;
        int grouped=(queue_head==r);
        RWord status=retire(r);
        if (status) { r->held=1; *ticket=r->id; return status; }
        if (!grouped) break;
        queue_head=next;
        if (!next) { queue_tail=NULL; break; }
        r=next;
    }
    *ticket=0;
    return R_OK;
}
static RWord park(RWord *ticket) {
    if (!*ticket) return R_CONSUMED;
    Resource *r=lookup(*ticket);
    if (!r || !r->held) return R_STALE;
    if (r==queue_head) { queue_head=NULL; queue_tail=NULL; }
    while (r) {
        Resource *next=r->next_release;
        r->next_release=NULL;
        r->held=0;
        r->state=PARKED;
        r=next;
    }
    *ticket=0;
    return R_OK;
}
static RWord count(RWord op) {
    RWord n=0;
    for (Block *b=&first;b;b=b->next) for (size_t i=0;i<24;i++) {
        Resource *r=b->rows+i;
        if (r->id && r->kind!=LOCAL_BORROW &&
            (op==R_LIVE?r->state==LIVE:op==R_PARKED?r->state==PARKED:r->state!=LIVE)) n++;
    }
    return n;
}
RWord aura_region_finished(void) {
    if (count(R_QUEUED)) return 76;
    for (Block *b=&first;b;b=b->next) for (size_t i=0;i<24;i++)
        if (b->rows[i].id) return 73;
    return 0;
}

static Resource *vector_at(void *base) {
    for (Block *b=&first;b;b=b->next) for (size_t i=0;i<24;i++) {
        Resource *r=b->rows+i;
        if (r->kind==VECTOR && r->state==LIVE && r->base==base) return r;
    }
    return NULL;
}
RWord aura_region_vec_reserve(void *ptr,RWord width,RWord required) {
    RegionVec *v=ptr;
    if (!width || required>PTRDIFF_MAX/width) return 0;
    if (required<=v->capacity) return 1;
    RWord capacity=required;
    if (v->capacity<=PTRDIFF_MAX/width/2 && v->capacity*2>capacity) capacity=v->capacity*2;
    RWord bytes=capacity*width;
    Resource *r=v->base?vector_at(v->base):entry();
    if (!r) {
        if (v->base) invariant_failure();
        return 0;
    }
    if (v->base && (r->provider&FAIL_RESIZE)) { r->provider &= ~FAIL_RESIZE; return 0; }
    if (!v->base && (vec_provider&FAIL_MAP)) return 0;
    long base=v->base?kernel(25,(long)v->base,r->bytes,bytes,1,0,0):kernel(9,0,bytes,3,0x22,-1,0);
    if (failed(base)) { linux_error(base); return 0; }
    if (!v->base) {
        RWord ignored;
        issue(&ignored,r,VECTOR,3,vec_provider);
    }
    r->base=v->base=(void*)base;
    r->bytes=bytes;
    v->capacity=capacity;
    return 1;
}
void aura_region_vec_finish(void *ptr,RWord width) {
    RegionVec *v=ptr;
    if (!v->base) return;
    Resource *r=vector_at(v->base);
    if (!r || !width || r->bytes/width!=v->capacity) invariant_failure();
    aura_region_drop(r->id);
    *v=(RegionVec){0};
}

static RWord live_pointer(const RegionPointer *p,Resource **resource) {
    if (!p->id) return R_NULL;
    if (p->space!=1) return R_SPACE;
    Resource *r=lookup(p->id);
    if (!r || (r->kind!=MAPPING && r->kind!=LOCAL_BORROW) ||
        r->state!=LIVE || r->generation!=p->generation) return R_STALE;
    if (!valid_rights(p->rights) || (p->rights&r->rights)!=p->rights) return R_PERMISSION;
    if (p->end>r->bytes || p->start>p->offset || p->offset>p->end) return R_BOUNDS;
    *resource=r;
    return R_OK;
}
static Resource *local_registration(const RegionView *v,RWord rights,RWord *scope) {
    for (RWord id=*scope;id;) {
        Resource *r=lookup(id);
        if (!r || r->kind!=LOCAL_BORROW) invariant_failure();
        if (r->base==v->address && r->bytes==v->bytes && r->rights==rights) return r;
        id=r->next_local;
    }
    Resource *r=entry();
    if (!r) return NULL;
    r->base=v->address;
    r->bytes=v->bytes;
    r->next_local=*scope;
    issue(scope,r,LOCAL_BORROW,rights,0);
    return r;
}
void aura_region_end_local(RWord *scope) {
    while (*scope) {
        Resource *r=lookup(*scope);
        if (!r || r->kind!=LOCAL_BORROW) invariant_failure();
        *scope=r->next_local;
        *r=(Resource){0};
    }
}
static int witnessed_locally(const RWord *scope,RWord identity) {
    if (!scope) return 0;
    for (RWord id=*scope;id;) {
        Resource *r=lookup(id);
        if (!r || r->kind!=LOCAL_BORROW) invariant_failure();
        if (id==identity) return 1;
        id=r->next_local;
    }
    return 0;
}
static RWord from_view(RegionPointer *out,const RegionView *v,
                       RWord type,RWord alignment,RWord rights,RWord *scope) {
    if ((uintptr_t)v->address%alignment) return R_ALIGNMENT;
    Resource *r;
    RWord off=0;
    if (!v->id) {
        if (!scope) return R_ORIGIN;
        if (!v->address && v->bytes) return R_NULL;
        r=local_registration(v,rights,scope);
        if (!r) return R_OOM;
    } else {
        r=lookup(v->id);
        if (active(r,MAPPING)) return R_STALE;
        if ((uintptr_t)v->address<(uintptr_t)r->base) return R_ORIGIN;
        off=(uintptr_t)v->address-(uintptr_t)r->base;
        RWord status=span(r,off,v->bytes,rights);
        if (status) return status;
    }
    *out=(RegionPointer){r->id,r->generation,1,off,off,off+v->bytes,type,rights};
    return R_OK;
}
static RWord access_pointer(const RegionPointer *p,RWord type,RWord size,RWord align,
                            RWord rights,void **addr) {
    Resource *r;
    RWord status=live_pointer(p,&r);
    if (status) return status;
    if (p->type!=type) return R_TYPE;
    if ((rights&p->rights)!=rights) return R_PERMISSION;
    if (((uintptr_t)r->base+p->offset)%align) return R_ALIGNMENT;
    if (size>p->end-p->offset) return R_BOUNDS;
    *addr=(unsigned char*)r->base+p->offset;
    return R_OK;
}
RWord aura_region_reborrow(void *out3,const void *basis3,const void *raw,RWord bytes,
                           RWord type,RWord rights,const RWord *scope) {
    const RegionView *basis=basis3;
    const RegionPointer *p=raw;
    void *addr=NULL;
    RWord status=access_pointer(p,type,bytes,1,rights,&addr);
    if (status) return status;
    Resource *r=lookup(p->id);
    if (basis->id ? basis->id!=p->id : r->kind!=LOCAL_BORROW || !witnessed_locally(scope,p->id))
        return R_ORIGIN;
    uintptr_t start=(uintptr_t)basis->address, actual=(uintptr_t)addr;
    if (actual<start || actual-start>basis->bytes || bytes>basis->bytes-(actual-start)) return R_BOUNDS;
    *(RegionView*)out3=(RegionView){addr,bytes,basis->id};
    return R_OK;
}
static void copy_bytes(void *to,const void *from,RWord bytes) {
    unsigned char *d=to;
    const unsigned char *s=from;
    for (RWord i=0;i<bytes;i++) d[i]=s[i];
}
static RWord pointer_op(RWord op,const RWord *a) {
    RegionPointer *out=(RegionPointer*)a[0];
    if (op==R_RAW_OF) return from_view(out,(const RegionView*)a[1],a[2],a[3],a[4],(RWord*)a[5]);
    if (op==R_RAW_READ || op==R_RAW_WRITE) {
        const RegionPointer *p=(const RegionPointer*)a[op==R_RAW_READ?1:0];
        void *value=(void*)a[op==R_RAW_READ?0:1], *ptr=NULL;
        RWord status=access_pointer(p,a[2],a[3],a[4],op==R_RAW_READ?1:3,&ptr);
        if (status) return status;
        if (op==R_RAW_READ) copy_bytes(value,ptr,a[3]);
        else copy_bytes(ptr,value,a[3]);
        return R_OK;
    }
    const RegionPointer *source=(const RegionPointer*)a[op==R_RAW_FROM?2:1];
    Resource *r;
    RWord status=live_pointer(source,&r);
    if (status) return status;
    RegionPointer result=*source;
    switch (op) {
    case R_RAW_ADD:
        if (a[2]>UINT64_MAX/a[3]) return R_OVERFLOW;
        if (a[2]*a[3]>result.end-result.offset) return R_BOUNDS;
        result.offset+=a[2]*a[3];
        break;
    case R_RAW_TOKEN: break;
    case R_RAW_FROM:
        if (a[3]!=result.space) return R_SPACE;
        if (a[5]!=result.type) return R_TYPE;
        if (!valid_rights(a[4]) || (a[4]&result.rights)!=a[4]) return R_PERMISSION;
        if (!a[6]) {
            if (!*(const RWord*)a[1]) return R_STALE;
            if (r->kind!=MAPPING || *(const RWord*)a[1]!=result.id) return R_ORIGIN;
        } else {
            const RegionView *v=(const RegionView*)a[1];
            RWord *scope=(RWord*)a[7];
            if ((a[4]&a[6])!=a[4]) return R_PERMISSION;
            if (v->id) {
                if (v->id!=result.id || r->kind!=MAPPING) return R_ORIGIN;
            } else {
                if (r->kind!=LOCAL_BORROW || !witnessed_locally(scope,result.id)) return R_ORIGIN;
            }
            uintptr_t start=(uintptr_t)v->address, origin=(uintptr_t)r->base;
            if (start>UINTPTR_MAX-v->bytes) return R_OVERFLOW;
            uintptr_t end=start+v->bytes, current=origin+result.offset;
            if (current<start || current>end) return R_BOUNDS;
            if (start>origin+result.start) result.start=start-origin;
            if (end<origin+result.end) result.end=end-origin;
        }
        result.rights=a[4];
        break;
    case R_RAW_CAST:
        if (!valid_rights(a[2]) || (a[2]&result.rights)!=a[2]) return R_PERMISSION;
        if (((uintptr_t)r->base+result.offset)%a[4]) return R_ALIGNMENT;
        if (result.offset!=result.end && a[5]>result.end-result.offset) return R_BOUNDS;
        result.type=a[3];
        result.rights=a[2];
        break;
    default: invariant_failure();
    }
    *out=result;
    return R_OK;
}
void aura_region_op(void *result,RWord op,const RWord *a) {
    RWord value=0;
    Resource *r;
    switch (op) {
    case R_ANON: value=map_region((RWord*)a[0],NULL,a[1],a[2],a[3],0,a[4]); break;
    case R_OPEN: value=open_file((RWord*)a[0],(const unsigned char*)a[1],a[2],a[3],a[4],a[5]); break;
    case R_FILE:
        r=lookup(*(RWord*)a[1]);
        value=r?map_region((RWord*)a[0],r,a[2],a[3],a[4],a[5],a[6]):R_STALE;
        break;
    case R_RESIZE: value=resize(lookup(*(RWord*)a[0]),a[1]); break;
    case R_SYNC:
        r=lookup(*(RWord*)a[0]);
        value=active(r,MAPPING);
        if (!value) {
            long rc=kernel(26,(long)r->base,r->bytes,4,0,0,0);
            if (failed(rc)) value=linux_error(rc);
        }
        break;
    case R_CLOSE: value=close_resource((RWord*)a[0],(RWord*)a[1]); break;
    case R_RETRY: value=retry((RWord*)a[0]); break;
    case R_PARK: value=park((RWord*)a[0]); break;
    case R_CHECK: value=span(lookup(*(RWord*)a[0]),a[1],a[2],a[3]); break;
    case R_ID: value=*(RWord*)a[0]; break;
    case R_LENGTH: case R_GENERATION:
        r=lookup(*(RWord*)a[0]);
        if (r && r->state==LIVE) value=op==R_LENGTH?r->bytes:r->generation;
        break;
    case R_ERRNO: value=last_errno; break;
    case R_LIVE: case R_PARKED: case R_QUEUED: value=count(op); break;
    case R_COLLECT: value=collect((RWord*)a[0]); break;
    case R_PROVIDER:
        if (a[0]>15) value=R_TYPE;
        else vec_provider=a[0];
        break;
    default: value=pointer_op(op,a); break;
    }
    *(RWord*)result=value;
}
