/* Trusted test provider: an unchanged mapping may be retried after refusal.
   The uncertain response deliberately promises nothing about the mapping. */
#include <stddef.h>
#include <stdint.h>
static unsigned refused;
static long unmap(void *p,size_t n) {
    long v;
    __asm__ volatile("syscall":"=a"(v):"a"(11L),"D"(p),"S"(n):"rcx","r11","memory");
    return v;
}
uint32_t aura_owned_provider_release(void *p,size_t n,uint32_t provider,uint32_t value) {
    if (provider==77 && value==22 && !refused++) return 8;
    if (provider==78 && value==22) return 9;
    return unmap(p,n)==0 ? 0 : 9;
}
