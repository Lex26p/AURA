/* Test-only link observer. IDs follow storage mappings across mremap and owner moves. */
#include <stddef.h>
#include <stdint.h>

struct vector { void *data; size_t length, capacity; };
extern uint64_t __real_aura_r11_reserve(struct vector *, size_t, size_t);
extern void __real_aura_r11_drop(struct vector *, size_t);
extern void aura_r11_stop(int);
static void *mapping[32];
static size_t issued;
static int refused;

static void event(unsigned char action, size_t id) {
    unsigned char bytes[] = {action, (unsigned char)id};
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(1L), "D"(2L), "S"(bytes), "d"(2L)
                      : "rcx","r11","memory");
    if (result != 2) aura_r11_stop(79);
}

static size_t identity(void *address) {
    for (size_t i = 1; i <= issued; ++i)
        if (mapping[i] == address) return i;
    aura_r11_stop(78);
    return 0;
}

uint64_t __wrap_aura_r11_reserve(struct vector *v, size_t width, size_t count) {
    if (FORCE_REFUSAL && !refused && width > 4096 && count) {
        refused = 1;
        event('F', 0);
        return 0;
    }
    size_t id = v->data ? identity(v->data) : 0;
    size_t old_capacity = v->capacity;
    uint64_t ok = __real_aura_r11_reserve(v, width, count);
    if (ok && v->capacity != old_capacity) {
        if (!id && ++issued >= sizeof mapping / sizeof *mapping) aura_r11_stop(78);
        if (!id) id = issued;
        mapping[id] = v->data;
        event(old_capacity ? 'G' : 'A', id);
    }
    return ok;
}

void __wrap_aura_r11_drop(struct vector *v, size_t width) {
    size_t id = identity(v->data);
    __real_aura_r11_drop(v, width);
    mapping[id] = NULL;
    event('D', id);
}
