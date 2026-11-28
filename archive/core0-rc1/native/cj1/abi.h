#ifndef AURA_CJ1_ABI_H
#define AURA_CJ1_ABI_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t tag;
    uint32_t value;
} AuraResult;

_Static_assert(sizeof(AuraResult) == 8 && _Alignof(AuraResult) == 4, "result ABI");
_Static_assert(offsetof(AuraResult, tag) == 0 && offsetof(AuraResult, value) == 4, "field ABI");
_Static_assert(sizeof(uint8_t[10]) == 10 && _Alignof(uint8_t[10]) == 1, "input ABI");

/* Explicit hidden return pointer required by the Core0 aggregate ABI. */
extern void AURA_PARSE(AuraResult *out, const uint8_t bytes[10], uint32_t length);

#endif
