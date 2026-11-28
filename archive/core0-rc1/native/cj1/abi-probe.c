/* Test process only. Links the very same retained token.o used by the worker. */
#define _POSIX_C_SOURCE 200809L
#include "abi.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint8_t before[16];
    AuraResult result;
    uint8_t after[16];
} Guarded;

static int check_case(const uint8_t bytes[10], uint8_t n, uint8_t tag, uint32_t expected) {
    for (int fill = 0x55; fill <= 0xaa; fill += 0x55) {
        uint8_t input[10], guard[16];
        Guarded out;
        memcpy(input, bytes, sizeof(input));
        memset(guard, fill, sizeof(guard));
        memset(&out, fill, sizeof(out));
        AURA_PARSE(&out.result, input, n);
        if (memcmp(out.before, guard, 16) || memcmp(out.after, guard, 16) ||
            memcmp(input, bytes, sizeof(input)) || out.result.tag != tag ||
            out.result.value != expected) return 0;
    }
    return 1;
}

static uint64_t nanoseconds(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) return 0;
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

int main(void) {
    const uint8_t max[] = "4294967295", overflow[] = "4294967296";
    const uint8_t prefix[10] = {'4','2',0xff,1,2,3,4,5,6,7};
    if (!check_case(max, 10, 0, UINT32_MAX) || !check_case(overflow, 10, 1, 0) ||
        !check_case(prefix, 2, 0, 42) || !check_case(max, 11, 1, 0) ||
        !check_case(prefix, 0, 1, 0)) return 1;
    const unsigned samples = 31, calls = 10000;
    uint64_t checksum = 0;
    printf("{\"canaryVectors\":5,\"bufferFills\":2,\"callsPerSample\":%u,"
           "\"totalCalls\":%u,\"samplesNsPerCall\":[", calls, samples * calls);
    for (unsigned s = 0; s < samples; ++s) {
        AuraResult out;
        uint64_t start = nanoseconds();
        for (unsigned i = 0; i < calls; ++i) {
            AURA_PARSE(&out, max, 10);
            checksum += out.value + (uint64_t)out.tag;
        }
        uint64_t stop = nanoseconds();
        if (!start || stop <= start) return 2;
        printf("%s%.3f", s ? "," : "", (double)(stop - start) / calls);
    }
    printf("],\"checksum\":%" PRIu64 "}\n", checksum);
    return checksum != (uint64_t)UINT32_MAX * samples * calls;
}
