/* Storage and word I/O for the Linux x86-64 structured Core1 ABI. */
#include <stddef.h>
#include <stdint.h>

#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error "structured Core1 requires Linux x86-64 LP64"
#endif

typedef struct {
    void *data;
    size_t length;
    size_t capacity;
} Vec;

static long kernel(long nr, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(nr), "D"(a), "S"(b), "d"(c),
                      "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return result;
}

__attribute__((noreturn)) void aura_r11_stop(int status) {
    kernel(231,status,0,0,0,0,0);
    __builtin_unreachable();
}

/* Preserve the current owner, data and length when an allocation is refused. */
uint64_t aura_r11_reserve(Vec *v, size_t width, size_t required) {
    if (!width || required > PTRDIFF_MAX / width) return 0;
    if (required <= v->capacity) return 1;
    size_t capacity = required;
    if (v->capacity && v->capacity <= (size_t)PTRDIFF_MAX / width / 2 &&
            v->capacity * 2 > required)
        capacity = v->capacity * 2;
    size_t bytes = capacity * width;
    long address = v->data
        ? kernel(25,(long)v->data,(long)(v->capacity * width),(long)bytes,1,0,0)
        : kernel(9,0,(long)bytes,3,0x22,-1,0);
    if ((unsigned long)address >= (unsigned long)-4095) return 0;
    v->data = (void *)address;
    v->capacity = capacity;
    return 1;
}

void aura_r11_drop(Vec *v, size_t width) {
    if (v->data && kernel(11,(long)v->data,(long)(v->capacity * width),0,0,0,0))
        aura_r11_stop(76);
    v->data = NULL;
    v->length = v->capacity = 0;
}

static uint64_t lookahead;
static int input_state; /* 0 unexamined, 1 complete word, 2 end of stream */

uint64_t aura_r11_eof(void) {
    if (input_state) return input_state == 2;
    unsigned char *p = (unsigned char *)&lookahead;
    size_t remaining = sizeof lookahead;
    while (remaining) {
        long got = kernel(0,0,(long)p,(long)remaining,0,0,0);
        if (got == -4) continue;
        if (!got && remaining == sizeof lookahead) {
            input_state = 2;
            return 1;
        }
        if (got <= 0) aura_r11_stop(64);
        remaining -= (size_t)got;
        p += got;
    }
    input_state = 1;
    return 0;
}

uint64_t aura_r11_read(void) {
    if (aura_r11_eof()) aura_r11_stop(64);
    input_state = 0;
    return lookahead;
}

void aura_r11_write(uint64_t word) {
    const unsigned char *p = (const unsigned char *)&word;
    size_t remaining = sizeof word;
    while (remaining) {
        long sent = kernel(1,1,(long)p,(long)remaining,0,0,0);
        if (sent == -4) continue;
        if (sent <= 0) aura_r11_stop(74);
        remaining -= (size_t)sent;
        p += sent;
    }
}
