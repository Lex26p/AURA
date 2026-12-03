/* Independent C client and provider for the ordinary R14 SysV bridge. */
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t tag;
    uint64_t value;
} Tagged;

_Static_assert(sizeof(Tagged) == 16 && _Alignof(Tagged) == 8, "SysV Tagged layout");
_Static_assert(offsetof(Tagged, tag) == 0 && offsetof(Tagged, value) == 8, "Tagged offsets");

typedef Tagged (*TransformTagged)(Tagged);
extern Tagged bridge_tagged_step(Tagged);

Tagged owner_tagged_round(TransformTagged transform, Tagged input) {
    Tagged arg = {(uint8_t)(input.tag + 2), input.value + 3};
    Tagged from_callback = transform(arg);
    Tagged from_export = bridge_tagged_step(from_callback);
    return (Tagged){(uint8_t)(from_export.tag + 1), from_export.value + 7};
}
