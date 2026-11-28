/* Linux x86-64 byte input/output for the opt-in Core1 flow profile.
   Library decisions and range bounds checks are compiled from the application. */
#include <stdint.h>
#include <stddef.h>

#if !defined(__x86_64__) || !defined(__linux__) || defined(__ILP32__)
#error "flow/1 requires Linux x86-64"
#endif

enum { MAX_ELEMENTS = 1048576 };
static uint32_t frame[2 + MAX_ELEMENTS];
static uint32_t elements;
static int ready;

static long system3(long code, long a, long b, long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(code),"D"(a),"S"(b),"d"(c)
                      : "rcx","r11","memory");
    return result;
}

__attribute__((noreturn)) static void stop(int status) {
    system3(231,status,0,0);
    __builtin_trap();
}

uint32_t aura_r9_fault(void) { stop(70); }

static void read_frame(void) {
    if (ready) return;
    size_t used=0;
    for (;;) {
        unsigned char extra;
        size_t room=sizeof frame-used;
        unsigned char *dst=room ? (unsigned char *)frame+used : &extra;
        long n=system3(0,0,(long)dst,(long)(room ? room : 1));
        if (n==-4) continue;
        if (n<0 || (!room && n>0)) stop(64);
        if (!n) break;
        used+=(size_t)n;
    }
    if (used<8 || used%4) stop(64);
    elements=(uint32_t)(used/4)-2;
    ready=1;
}

uint32_t aura_r9_length(void) { read_frame(); return elements; }
uint32_t aura_r9_target(void) { read_frame(); return frame[0]; }
uint32_t aura_r9_limit(void) { read_frame(); return frame[1]; }

uint32_t aura_r9_read(uint32_t index) {
    read_frame();
    if (index>=elements) stop(70);
    return frame[2+index];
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
