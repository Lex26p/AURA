/* Linux x86-64 storage. Core1-generated code decides which typed fields and
   initialized elements to transfer or destroy. Metadata uses private mappings. */
#include <stddef.h>
#include <stdint.h>

typedef uint32_t Word;
typedef uint64_t Id;
enum { STORAGE=1, LEASE, VECTOR };
enum { LIVE=1, QUEUED, REFUSED, UNCERTAIN, PARKED };
enum { OK=0, OUT_OF_MEMORY, RESOURCE_LIMIT, INVALID_SIZE, SIZE_OVERFLOW,
       PROVIDER_REFUSED, INSUFFICIENT_CAPACITY, STALE_IDENTITY, RELEASE_FAILED,
       RELEASE_UNCERTAIN, IDENTIFIER_EXHAUSTED, INVALID_STATE, METADATA_EXHAUSTED };

typedef struct {
    Id id, next;
    size_t bytes, length, capacity, quota;
    Word *base;
    Word kind, state, width, provider, value, legacy_id, wide, error;
} Region;
enum { PAGE_ROWS=32 };
typedef struct Page {
    struct Page *next;
    size_t used;
    Region row[PAGE_ROWS];
} Page;

static Page *pages;
static Id sequence;
static Word legacy_sequence;
static unsigned char mutex;
static int observing;

static long linux6(long n,long a,long b,long c,long d,long e,long f) {
    register long d4 __asm__("r10")=d;
    register long d5 __asm__("r8")=e;
    register long d6 __asm__("r9")=f;
    long value;
    __asm__ volatile("syscall":"=a"(value):"a"(n),"D"(a),"S"(b),"d"(c),"r"(d4),"r"(d5),"r"(d6)
                     :"rcx","r11","memory");
    return value;
}
static void lock(void) {
    while (__atomic_test_and_set(&mutex,__ATOMIC_ACQUIRE)) __asm__ volatile("pause");
}
static void unlock(void) { __atomic_clear(&mutex,__ATOMIC_RELEASE); }
__attribute__((noreturn)) static void stop(Word status) {
    linux6(231,status,0,0,0,0,0);
    __builtin_trap();
}
static Id pair(Word lo,Word hi) { return ((Id)hi<<32)|lo; }
static void put_id(Word *out,Id id) { out[0]=(Word)id; out[1]=(Word)(id>>32); }
static void result(Word *out,Word error,Id id) { out[0]=error; put_id(out+1,id); }
static void *map(size_t bytes) {
    long v=linux6(9,0,(long)bytes,3,0x22,-1,0);
    return (unsigned long)v>=(unsigned long)-4095 ? NULL : (void *)v;
}
/* A trusted fixture can link a provider which refuses before releasing its
   mapping. An unconfirmed Linux result is quarantined and cannot be retried. */
__attribute__((weak,noinline))
Word aura_owned_provider_release(void *base,size_t bytes,Word provider,Word value) {
    (void)provider; (void)value;
    return linux6(11,(long)base,(long)bytes,0,0,0,0)==0 ? OK : RELEASE_UNCERTAIN;
}

static Region *find(Id id) {
    if (id) for (Page *p=pages;p;p=p->next) {
        for (size_t i=0;i<PAGE_ROWS;i++) if (p->row[i].id==id) return &p->row[i];
    }
    return NULL;
}
static Region *require(Id id,Word kind,int queued_access) {
    Region *s=find(id);
    if (!s || s->kind!=kind || !(s->state==LIVE || (queued_access && s->state==QUEUED))) stop(72);
    return s;
}
static Word bytes_for(size_t count,Word width,size_t *bytes) {
    if (!width) return INVALID_SIZE;
    if (count>(size_t)PTRDIFF_MAX/sizeof(Word)/width) return SIZE_OVERFLOW;
    *bytes=count ? count*width*sizeof(Word) : sizeof(Word);
    return OK;
}
static void trim_empty(void) {
    /* Keep one reusable slab. Failure to return an empty slab keeps its
       metadata registered; it remains available for a future allocation. */
    Page **link=&pages;
    while (*link) {
        Page *p=*link,*next=p->next;
        if (!p->used && (next || link!=&pages) &&
            linux6(11,(long)p,sizeof(*p),0,0,0,0)==0) *link=next;
        else link=&p->next;
    }
}
static Region *create(Word kind,Word wide,size_t count,Word width,size_t limit,Word provider,Word value,Word *status) {
    size_t bytes;
    *status=bytes_for(count,width,&bytes);
    if (*status) return NULL;
    if (count>limit) { *status=INSUFFICIENT_CAPACITY; return NULL; }
    if (sequence==(wide ? UINT64_MAX : UINT32_MAX) || (!wide && sequence>UINT32_MAX) ||
        (!wide && kind==LEASE && legacy_sequence==UINT32_MAX)) {
        *status=IDENTIFIER_EXHAUSTED; return NULL;
    }
    Page *page=pages;
    int fresh_page=0;
    while (page && page->used==PAGE_ROWS) page=page->next;
    if (!page) {
        page=map(sizeof(*page));
        if (!page) { *status=METADATA_EXHAUSTED; return NULL; }
        page->next=pages; pages=page; fresh_page=1;
    }
    Word *data=map(bytes);
    if (!data) {
        *status=OUT_OF_MEMORY;
        if (fresh_page) {
            Page *next=page->next;
            if (linux6(11,(long)page,sizeof(*page),0,0,0,0)==0) pages=next;
        }
        return NULL;
    }
    size_t i=0;
    while (page->row[i].id) i++;
    Region *s=&page->row[i];
    *s=(Region){.id=++sequence,.base=data,.bytes=bytes,.capacity=count,.quota=limit,.width=width,
                .kind=kind,.state=LIVE,.wide=wide,.provider=provider,.value=value};
    if (kind==LEASE) {
        data[0]=value;
        if (!wide) s->legacy_id=++legacy_sequence;
    }
    page->used++;
    return s;
}
static void event(Word action,const Region *s,Word status) {
    if (!observing || s->kind!=LEASE) return;
    Word record[6]={action,(Word)s->id,(Word)(s->id>>32),s->provider,s->value,status};
    size_t bytes=sizeof record;
    if (!s->wide) {
        bytes=4*sizeof(Word);
        record[1]=s->legacy_id; record[2]=s->provider; record[3]=s->value;
    }
    size_t done=0;
    while (done<bytes) {
        long n=linux6(1,2,(long)((const unsigned char *)record+done),(long)(bytes-done),0,0,0);
        if (n==-4) continue;
        if (n<=0) stop(74);
        done+=(size_t)n;
    }
}
static Word retire(Region *s) {
    Word status=aura_owned_provider_release(s->base,s->bytes,s->provider,s->value);
    if (status) {
        s->state=status==RELEASE_FAILED || status==PROVIDER_REFUSED ? REFUSED : UNCERTAIN;
        s->error=s->state==UNCERTAIN ? RELEASE_UNCERTAIN : status;
        event(3,s,s->error);
        return s->error;
    }
    event(2,s,OK);
    for (Page *p=pages;p;p=p->next) {
        if ((uintptr_t)s>=(uintptr_t)&p->row[0] && (uintptr_t)s<(uintptr_t)&p->row[PAGE_ROWS]) {
            *s=(Region){0}; p->used--; trim_empty(); return OK;
        }
    }
    stop(72);
}

/* R9/1 checked compatibility facade. Old wire types have an explicit U32
   identity bound. New clients use the result ABI below. */
Word aura_owned_observe(void) { lock(); observing=1; unlock(); return 0; }
Word aura_owned_allocate(Word count,Word stride,Word limit) {
    Word status; lock();
    Region *s=create(STORAGE,0,count,stride,limit,0,0,&status);
    Word token=s?(Word)s->id:0; unlock(); return token;
}
Word aura_owned_read(Word token,Word offset) {
    lock(); Region *s=require(token,STORAGE,0);
    if (offset>=s->capacity*s->width) stop(72);
    Word v=s->base[offset]; unlock(); return v;
}
Word aura_owned_write(Word token,Word offset,Word value) {
    lock(); Region *s=require(token,STORAGE,0);
    if (offset>=s->capacity*s->width) stop(72);
    s->base[offset]=value; unlock(); return 0;
}
Word aura_owned_free(Word token) {
    lock(); if (retire(require(token,STORAGE,0))) stop(75);
    unlock(); return 0;
}
Word aura_owned_new_lease(Word provider,Word value) {
    Word status; lock();
    Region *s=provider?create(LEASE,0,1,1,1,provider,value,&status):NULL;
    if (!s) stop(71);
    event(1,s,0); Word id=(Word)s->id; unlock(); return id;
}
Word aura_owned_lease_id(Word token) { lock(); Word v=require(token,LEASE,0)->legacy_id; unlock(); return v; }
Word aura_owned_lease_provider(Word token) { lock(); Word v=require(token,LEASE,0)->provider; unlock(); return v; }
Word aura_owned_lease_value(Word token) { lock(); Word v=require(token,LEASE,0)->base[0]; unlock(); return v; }
Word aura_owned_finish_lease(Word token) {
    lock(); if (retire(require(token,LEASE,0))) stop(75);
    unlock(); return 0;
}
Word aura_owned_require(Word token) { if (!token) stop(71); return token; }
Word aura_owned_finished(void) {
    lock();
    int live=0,parked=0;
    for (Page *p=pages;p;p=p->next) for (size_t i=0;i<PAGE_ROWS;i++) if (p->row[i].id) {
        live=1; parked|=p->row[i].state==PARKED;
    }
    unlock();
    if (live) stop(parked ? 76 : 73);
    return 0;
}

/* Array results follow the W5 hidden-return-pointer ABI. Each operation
   returns status and the complete 64-bit identity in the same invocation. */
void aura_owner_lease(Word out[3],Word provider,Word value) {
    Word status=PROVIDER_REFUSED; lock();
    Region *s=provider?create(LEASE,1,1,1,1,provider,value,&status):NULL;
    if (s) event(1,s,0);
    result(out,status,s?s->id:0); unlock();
}
void aura_owner_vec(Word out[3],Word clo,Word chi,Word width,Word qlo,Word qhi) {
    Word status; lock();
    Region *s=create(VECTOR,1,pair(clo,chi),width,pair(qlo,qhi),0,0,&status);
    result(out,status,s?s->id:0); unlock();
}
Word aura_owner_value(Word lo,Word hi) {
    lock(); Word v=require(pair(lo,hi),LEASE,0)->base[0]; unlock(); return v;
}
Word aura_owner_provider(Word lo,Word hi) {
    lock(); Word v=require(pair(lo,hi),LEASE,0)->provider; unlock(); return v;
}
void aura_owner_len(Word out[2],Word lo,Word hi) {
    lock(); put_id(out,require(pair(lo,hi),VECTOR,1)->length); unlock();
}
Word aura_owner_reserve(Word lo,Word hi) {
    lock(); Region *s=find(pair(lo,hi));
    Word status=OK;
    if (!s || s->kind!=VECTOR) status=STALE_IDENTITY;
    else if (s->state!=LIVE) status=INVALID_STATE;
    else if (s->length==SIZE_MAX) status=SIZE_OVERFLOW;
    else if (s->length==s->quota) status=INSUFFICIENT_CAPACITY;
    else if (s->length==s->capacity) {
        size_t bytes,count=s->length+1;
        status=bytes_for(count,s->width,&bytes);
        if (!status) {
            /* mremap prepares the new storage in one kernel operation; failed
               growth leaves the old mapping, bytes, identity and count intact. */
            long p=linux6(25,(long)s->base,(long)s->bytes,(long)bytes,1,0,0);
            if ((unsigned long)p>=(unsigned long)-4095) status=OUT_OF_MEMORY;
            else { s->base=(Word *)p; s->capacity=count; s->bytes=bytes; }
        }
    }
    unlock(); return status;
}
Word aura_owner_set_slot(Word lo,Word hi,Word column,Word value) {
    lock(); Region *s=require(pair(lo,hi),VECTOR,0);
    if (s->length>=s->capacity || column>=s->width) stop(72);
    s->base[s->length*s->width+column]=value; unlock(); return 0;
}
Word aura_owner_commit(Word lo,Word hi) {
    lock(); Region *s=require(pair(lo,hi),VECTOR,0);
    if (s->length>=s->capacity) stop(72);
    s->length++; unlock(); return 0;
}
Word aura_owner_item(Word lo,Word hi,Word ilo,Word ihi,Word column) {
    lock(); Region *s=require(pair(lo,hi),VECTOR,1);
    size_t i=pair(ilo,ihi);
    if (i>=s->length || column>=s->width) stop(72);
    Word v=s->base[i*s->width+column]; unlock(); return v;
}
void aura_owner_last(Word out[2],Word lo,Word hi) {
    lock(); Region *s=require(pair(lo,hi),VECTOR,0);
    if (!s->length) stop(72);
    put_id(out,s->length-1); unlock();
}
Word aura_owner_pop(Word lo,Word hi) {
    lock(); Region *s=require(pair(lo,hi),VECTOR,0);
    if (!s->length) stop(72);
    s->length--; unlock(); return 0;
}

/* An intrusive queue uses the obligations' existing metadata. Building
   cleanup never needs fresh memory, even when the process has exhausted it. */
void aura_owner_queue(Word out[2],Word lo,Word hi,Word nextlo,Word nexthi) {
    Id id=pair(lo,hi),next=pair(nextlo,nexthi);
    lock(); Region *s=find(id);
    if (!s || s->state!=LIVE || (next && (!find(next) || find(next)->state!=QUEUED))) stop(72);
    s->next=next; s->state=QUEUED; put_id(out,id); unlock();
}
void aura_owner_release(Word out[3],Word lo,Word hi) {
    Id id=pair(lo,hi);
    lock();
    while (id) {
        Region *s=find(id);
        if (!s) { result(out,STALE_IDENTITY,0); unlock(); return; }
        if (s->state!=QUEUED && s->state!=REFUSED) {
            result(out,s->state==UNCERTAIN ? RELEASE_UNCERTAIN : INVALID_STATE,id); unlock(); return;
        }
        Id next=s->next;
        Word status=retire(s);
        if (status) { result(out,status,id); unlock(); return; }
        id=next;
    }
    result(out,OK,0); unlock();
}
Word aura_owner_park(Word lo,Word hi) {
    lock(); Region *s=find(pair(lo,hi));
    if (!s || !(s->state==REFUSED || s->state==UNCERTAIN)) stop(72);
    s->state=PARKED; event(4,s,s->error); unlock(); return 0;
}
