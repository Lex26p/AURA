/* Linux x86-64 byte input/output for the opt-in Core1 flow profile.
   Library decisions and range bounds checks are compiled from the application. */
#include <stdint.h>
#include <stddef.h>

#if !defined(__x86_64__) || !defined(__linux__) || defined(__ILP32__)
#error "flow/1 requires Linux x86-64"
#endif

static uint32_t *frame;
static size_t words;
static int ready;

static long system6(long code, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(code),"D"(a),"S"(b),"d"(c),
                      "r"(r10),"r"(r8),"r"(r9) : "rcx","r11","memory");
    return result;
}

static long system3(long code, long a, long b, long c) {
    return system6(code,a,b,c,0,0,0);
}

__attribute__((noreturn)) static void stop(int status) {
    system3(231,status,0,0);
    __builtin_trap();
}

uint32_t aura_r9_fault(void) { stop(70); }

static void read_frame(void) {
    if (ready) return;
    unsigned char chunk[16384];
    unsigned char *data=NULL;
    size_t used=0,capacity=0;
    for (;;) {
        long n=system3(0,0,(long)chunk,sizeof chunk);
        if (n==-4) continue;
        if (n<0) stop(64);
        if (!n) break;
        if ((size_t)n>PTRDIFF_MAX-used) stop(65);
        size_t required=used+(size_t)n;
        if (required>capacity) {
            size_t next=capacity ? capacity : sizeof chunk;
            while (next<required) {
                if (next>PTRDIFF_MAX/2) { next=required; break; }
                next*=2;
            }
            long replacement=capacity ? system6(25,(long)data,(long)capacity,(long)next,1,0,0)
                                      : system6(9,0,(long)next,3,0x22,-1,0);
            if ((unsigned long)replacement>=(unsigned long)-4095) stop(71);
            capacity=next;
            data=(unsigned char *)replacement;
        }
        for (size_t i=0;i<(size_t)n;i++) data[used+i]=chunk[i];
        used+=(size_t)n;
    }
    if (used<8 || used%4) stop(64);
    frame=(uint32_t *)data;
    words=used/4;
    ready=1;
}

uint32_t aura_r9_length(void) {
    read_frame();
    if (words-2>UINT32_MAX) stop(65);
    return (uint32_t)(words-2);
}
uint32_t aura_r9_target(void) { read_frame(); return frame[0]; }
uint32_t aura_r9_limit(void) { read_frame(); return frame[1]; }

uint32_t aura_r9_read(uint32_t index) {
    read_frame();
    if (index>=words-2) stop(70);
    return frame[(size_t)index+2];
}

static size_t wide_length(void) {
    read_frame();
    if (words<3) stop(64);
    return words-3;
}

uint32_t aura_r10_length_low(void) { return (uint32_t)wide_length(); }
uint32_t aura_r10_length_high(void) { return (uint32_t)(wide_length()>>32); }
uint32_t aura_r10_target(void) { (void)wide_length(); return frame[0]; }
uint32_t aura_r10_limit_low(void) { (void)wide_length(); return frame[1]; }
uint32_t aura_r10_limit_high(void) { (void)wide_length(); return frame[2]; }

static uint64_t lanes(uint32_t low,uint32_t high) {
    return ((uint64_t)high<<32)|low;
}

uint32_t aura_r10_read(uint32_t low,uint32_t high) {
    uint64_t index=lanes(low,high);
    if (index>=wide_length()) stop(70);
    return frame[3+index];
}

/* W5 transports the two words independently, including across nested calls.
   The operation selector is a compiler literal (0 = add, 1 = multiply). */
static uint64_t wide_result(uint32_t op,uint64_t a,uint64_t b) {
    return op==0 ? a+b : a*b;
}
uint32_t aura_r10_arith_low(uint32_t op,uint32_t al,uint32_t ah,uint32_t bl,uint32_t bh) {
    return (uint32_t)wide_result(op,lanes(al,ah),lanes(bl,bh));
}
uint32_t aura_r10_arith_high(uint32_t op,uint32_t al,uint32_t ah,uint32_t bl,uint32_t bh) {
    return (uint32_t)(wide_result(op,lanes(al,ah),lanes(bl,bh))>>32);
}
uint32_t aura_r10_arith_overflow(uint32_t op,uint32_t al,uint32_t ah,uint32_t bl,uint32_t bh) {
    uint64_t a=lanes(al,ah), b=lanes(bl,bh), out;
    return op==0 ? __builtin_add_overflow(a,b,&out) : __builtin_mul_overflow(a,b,&out);
}
uint32_t aura_r10_compare(uint32_t op,uint32_t al,uint32_t ah,uint32_t bl,uint32_t bh) {
    return op==0 ? lanes(al,ah)==lanes(bl,bh) : lanes(al,ah)<lanes(bl,bh);
}

uint32_t aura_r9_write(uint32_t value) {
    size_t used=0;
    while (used<sizeof value) {
        long n=system3(1,1,(long)((unsigned char *)&value+used),(long)(sizeof value-used));
        if (n==-4) continue;
        if (n<=0) stop(74);
        used+=(size_t)n;
    }
    return 0;
}
