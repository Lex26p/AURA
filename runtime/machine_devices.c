/* system-machine/1, single-thread Linux-test device provider. */
#include <stddef.h>
#include <stdint.h>

typedef uint64_t Word;
typedef void (*Handler)(Word *result, const Word *const arguments[2]);
typedef struct { Word owner, value; } Token;
enum { OK, BUSY, EMPTY, SIZE, ALIGNMENT, BOUNDS, DEVICE_OWNS, STALE_TICKET,
       PIN_FAILED, UNPIN_FAILED, DEVICE_ERROR, MASKED, LIMIT };
enum { SLOTS=8, PAGE=4096 };
enum { CREATE=1, START, ACK, CLOSE_DMA, BUS, READ_WORD, WRITE_WORD, SAME_ADDRESS,
       BIND, MASK, DELIVER, CLOSE_IRQ, COLLECT };

/* Pages belong exclusively to the Linux-test provider, one per issued buffer.
   The DMA operation never receives an arbitrary process address from CJ1. */
static _Alignas(PAGE) unsigned char pages[SLOTS][PAGE];
typedef struct { Word owner, bytes, ticket; int detached; } Buffer;
typedef struct { Word owner; Handler handler; int masked, delivering; } Endpoint;
static Buffer buffers[SLOTS];
static Endpoint endpoints[SLOTS];
static Word serial;

static Word fresh(void) {
    return serial==UINT64_MAX ? 0 : ++serial;
}
static long pin_pages(long nr, void *address, Word size) {
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(nr),"D"(address),"S"(size):"rcx","r11","memory");
    return result;
}
static Word *word(Word address) { return (Word *)(uintptr_t)address; }
static Token *token(Word address) { return (Token *)(uintptr_t)address; }
static int slot_of(Word id) {
    for (int i=0; id && i<SLOTS; i++) if (buffers[i].owner==id) return i;
    return -1;
}
static Endpoint *endpoint(Word id) {
    for (int i=0; id && i<SLOTS; i++) if (endpoints[i].owner==id) return &endpoints[i];
    return NULL;
}
static Word create(Word *out, Word length, Word align) {
    if (*out) return BUSY;
    if (!length || length>PAGE) return SIZE;
    if (!align || (align & (align-1)) || align>PAGE) return ALIGNMENT;
    for (int i=0;i<SLOTS;i++) if (!buffers[i].owner) {
        Word owner=fresh();
        if (!owner) return LIMIT;
        for (Word j=0;j<length;j++) pages[i][j]=0;
        buffers[i]=(Buffer){.owner=owner,.bytes=length};
        *out=owner;
        return OK;
    }
    return LIMIT;
}
static Word dma(Word op,const Word *a) {
    Word *owner=word(a[0]);
    if (op==CREATE) return create(owner,a[1],a[2]);
    if (op==COLLECT) {
        if (*owner) return BUSY;
        for (int i=0;i<SLOTS;i++) if (buffers[i].detached) {
            Buffer *b=&buffers[i];
            *owner=b->owner;
            *token(a[1])=(Token){b->owner,b->ticket};
            b->detached=0;
            return OK;
        }
        return EMPTY;
    }
    int i=slot_of(*owner);
    if (i<0 || buffers[i].detached) return EMPTY;
    Buffer *b=&buffers[i];
    if (op==START) {
        if (b->ticket) return DEVICE_OWNS;
        Word generation=fresh();
        if (!generation) return LIMIT;
        if (pin_pages(149,pages[i],b->bytes)<0) return PIN_FAILED;
        __asm__ volatile("sfence":::"memory");
        b->ticket=generation;
        *token(a[1])=(Token){b->owner,generation};
        return OK;
    }
    if (op==ACK) {
        Token expected=*token(a[1]);
        if (!b->ticket || expected.owner!=b->owner || expected.value!=b->ticket) return STALE_TICKET;
        __asm__ volatile("mfence":::"memory");
        if (pin_pages(150,pages[i],b->bytes)<0) return UNPIN_FAILED;
        b->ticket=0;
        return a[2] ? DEVICE_ERROR : OK;
    }
    if (op==BUS) {
        *token(a[1])=(Token){b->owner,UINT64_C(0xa14000000000)+(Word)i*PAGE};
        return OK;
    }
    if (b->ticket) return DEVICE_OWNS;
    if (op==CLOSE_DMA) {
        *b=(Buffer){0};
        *owner=0;
        return OK;
    }
    Word offset=a[1];
    if (offset%sizeof(Word)) return ALIGNMENT;
    if (offset>b->bytes || b->bytes-offset<sizeof(Word)) return BOUNDS;
    /* Keep the DMA store byte-addressable under C's aliasing rules. */
    if (op==READ_WORD) {
        Word result=0;
        for (unsigned n=0;n<8;n++) result|=(Word)pages[i][offset+n]<<(8*n);
        *word(a[2])=result;
    } else if (op==WRITE_WORD) {
        for (unsigned n=0;n<8;n++) pages[i][offset+n]=(unsigned char)(a[2]>>(8*n));
    }
    return OK;
}
Word aura_machine_bind(Word opcode, const Word *a, Handler handler) {
    Word *out=word(a[0]);
    if (opcode!=BIND || !handler) return EMPTY;
    if (*out) return BUSY;
    for (int i=0;i<SLOTS;i++) if (!endpoints[i].owner) {
        Word owner=fresh();
        if (!owner) return LIMIT;
        endpoints[i]=(Endpoint){.owner=owner,.handler=handler,.masked=1};
        *out=owner;
        return OK;
    }
    return LIMIT;
}
Word aura_machine_device(Word op, const Word *a) {
    if (op==SAME_ADDRESS) {
        const Token *x=token(a[0]),*y=token(a[1]);
        return slot_of(x->owner)>=0 && x->owner==y->owner && x->value==y->value;
    }
    if (op<=WRITE_WORD || op==COLLECT) return dma(op,a);
    Word *owner=word(a[0]);
    Endpoint *e=endpoint(*owner);
    if (!e) return EMPTY;
    if (e->delivering) return BUSY;
    if (op==MASK) { e->masked=(a[1]!=0); return OK; }
    if (op==DELIVER) {
        if (e->masked) return MASKED;
        if (a[1]<32 || a[1]>255) return BOUNDS;
        Word vector=a[1], value=a[2], ack=0;
        const Word *args[2]={&vector,&value};
        e->delivering=1;
        e->handler(&ack,args);
        *word(a[3])=ack;
        e->delivering=0;
        return OK;
    }
    if (op!=CLOSE_IRQ) return EMPTY;
    *owner=0;
    *e=(Endpoint){0};
    return OK;
}
void aura_machine_drop(Word *owner,Word close_op) {
    if (!*owner) return;
    Word args[]={(Word)(uintptr_t)owner};
    Word status=aura_machine_device(close_op,args);
    if (status==DEVICE_OWNS) {
        int i=slot_of(*owner);
        if (i>=0) buffers[i].detached=1;
        *owner=0;
    }
}
Word aura_machine_finished(void) {
    for (int i=0;i<SLOTS;i++) if (buffers[i].owner || endpoints[i].owner) return 76;
    return 0;
}
