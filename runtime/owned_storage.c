/* Linux x86-64 word storage and linear mappings. Container lengths, transfers,
   element construction and destruction are executed in the compiled W5 code. */
#include <stdint.h>
#include <stddef.h>

typedef uint32_t Word;
enum { STORAGE=1, LEASE=2, SLOTS=512, MAX_WORDS=1048576 };
typedef struct {
    Word token, kind, words, provider, lease_id;
    Word *base;
} Region;
static Region regions[SLOTS];
static Word generation, next_lease;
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

__attribute__((noreturn)) static void stop(Word status) {
    linux6(231,status,0,0,0,0,0);
    __builtin_trap();
}

static Region *lookup(Word token,Word kind) {
    if (token) for (size_t i=0;i<SLOTS;i++)
        if (regions[i].token==token && regions[i].kind==kind) return &regions[i];
    stop(72);
}

static Region *allocate(Word words,Word quota,Word kind) {
    if (words>quota || words>MAX_WORDS || generation==UINT32_MAX) return 0;
    size_t bytes=words ? 4ul*words : 4ul;
    for (size_t i=0;i<SLOTS;i++) if (!regions[i].token) {
        long p=linux6(9,0,(long)bytes,3,0x22,-1,0);
        if ((unsigned long)p>=(unsigned long)-4095) return 0;
        Region *s=&regions[i];
        *s=(Region){.token=++generation,.kind=kind,.words=words,.base=(Word *)p};
        return s;
    }
    return 0;
}

static void release(Region *s) {
    long status=linux6(11,(long)s->base,s->words ? (long)s->words*4 : 4,0,0,0,0);
    if (status<0) stop(75);
    *s=(Region){0};
}

static void event(Word action,Word id,Word provider,Word value) {
    if (!observing) return;
    const Word record[4]={action,id,provider,value};
    size_t done=0;
    while (done<sizeof record) {
        long n=linux6(1,2,(long)((const unsigned char *)record+done),(long)(sizeof record-done),0,0,0);
        if (n==-4) continue;
        if (n<=0) stop(74);
        done+=(size_t)n;
    }
}

Word aura_owned_observe(void) { observing=1; return 0; }
Word aura_owned_allocate(Word count,Word stride,Word limit) {
    if (count>limit || !stride || count>MAX_WORDS/stride) return 0;
    Region *s=allocate(count*stride,MAX_WORDS,STORAGE);
    return s ? s->token : 0;
}
Word aura_owned_read(Word token,Word offset) {
    Region *s=lookup(token,STORAGE);
    if (offset>=s->words) stop(72);
    return s->base[offset];
}
Word aura_owned_write(Word token,Word offset,Word value) {
    Region *s=lookup(token,STORAGE);
    if (offset>=s->words) stop(72);
    s->base[offset]=value;
    return 0;
}
Word aura_owned_free(Word token) { release(lookup(token,STORAGE)); return 0; }
Word aura_owned_new_lease(Word provider,Word value) {
    if (!provider || next_lease==UINT32_MAX) stop(71);
    Region *s=allocate(1,1,LEASE);
    if (!s) stop(71);
    s->provider=provider;
    s->lease_id=++next_lease;
    *s->base=value;
    event(1,s->lease_id,s->provider,value);
    return s->token;
}
Word aura_owned_lease_id(Word token) { return lookup(token,LEASE)->lease_id; }
Word aura_owned_lease_provider(Word token) { return lookup(token,LEASE)->provider; }
Word aura_owned_lease_value(Word token) { return *lookup(token,LEASE)->base; }
Word aura_owned_finish_lease(Word token) {
    Region *s=lookup(token,LEASE);
    Word id=s->lease_id, provider=s->provider, value=*s->base;
    release(s);
    event(2,id,provider,value);
    return 0;
}
Word aura_owned_require(Word token) { if (!token) stop(71); return token; }
Word aura_owned_finished(void) {
    for (size_t i=0;i<SLOTS;i++) if (regions[i].token) stop(73);
    return 0;
}
