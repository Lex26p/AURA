/* Timing harness for the retained W8.2 object; never linked into the compiler. */
#define _POSIX_C_SOURCE 200809L
#include "abi.h"
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

int main(void) {
    /* Rows are the length and ten payload bytes from the actual wire request. */
    uint8_t row[128][11];
    size_t count = fread(row, sizeof(row[0]), 128, stdin);
    if (!count || getchar() != EOF || ferror(stdin)) return 1;
    const unsigned repetitions = 1 + 2048 / count;
    uint64_t checksum = 0;
    printf("{\"repetitions\":%u,\"samplesNs\":[", repetitions);
    for (unsigned sample = 0; sample < 101; ++sample) {
        uint64_t begin = now();
        for (unsigned repeat = 0; repeat < repetitions; ++repeat) {
            for (size_t i = 0; i < count; ++i) {
                AuraResult out;
                AURA_PARSE(&out, row[i] + 1, row[i][0]);
                checksum += (uint64_t)out.value + out.tag;
            }
        }
        uint64_t end = now();
        if (!begin || end <= begin) return 2;
        printf("%s%.3f", sample ? "," : "", (double)(end - begin) / repetitions);
    }
    printf("],\"checksum\":%" PRIu64 "}\n", checksum);
    return 0;
}
