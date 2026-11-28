/* Independent SysV AMD64 fixture. This translation unit never sees the
   compiler-generated declarations or uses the application's function IR. */
#include <stddef.h>
#include <stdint.h>

struct pair { uint32_t left, right; };
_Static_assert(sizeof(struct pair)==8 && _Alignof(struct pair)==4 &&
               offsetof(struct pair,right)==4,"pair ABI");

uint32_t aura_ext_mix(uint32_t left,uint32_t right) { return 3u*left+right; }
uint32_t aura_ext_pair(struct pair x) { return 3u*x.left+x.right; }
uint32_t aura_ext_load(const uint32_t *value) { return *value; }

#ifdef AURA_STATIC_SPAN
const uint32_t *aura_ext_words(void) {
    static const uint32_t values[2]={170001,93007};
    return values;
}
#endif

#ifdef AURA_CALLBACK
extern uint32_t aura_exported_step(uint32_t);
uint32_t aura_ext_callback(uint32_t value) { return aura_exported_step(value)+1u; }
#endif
