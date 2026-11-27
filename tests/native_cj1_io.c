/* Test the shipping frame loops with deterministic short transfers and faults.
 * The supplied ABI result is a fixture. Native parser acceptance uses the real ELF. */
#include "abi.h"
#include <stdio.h>
#include <string.h>

extern int worker_main(void);
static const uint8_t input[18] = {'A','8','R','Q',1,1,8,0,'1','6','9','0','9','0','6','0',0,0};
static const uint8_t expected[12] = {'A','8','R','S',1,1,0,0,4,3,2,1};
static uint8_t output[12];
static size_t consumed, produced, read_calls, write_calls, entries;
enum mode { SHORT, BAD_TAG, BAD_PAYLOAD, READ_FAIL, WRITE_FAIL, WRITE_ZERO };
static enum mode active;

long aura_read(void *buffer, unsigned long count) {
    if (++read_calls == 2) return -4;
    if (active == READ_FAIL && consumed == 3) return -5;
    size_t available = sizeof(input) - consumed;
    size_t n = count < available ? count : available;
    if (n > 3) n = 3;
    memcpy(buffer, input + consumed, n);
    consumed += n;
    return (long)n;
}

long aura_write(const void *buffer, unsigned long count) {
    if (++write_calls == 2) return -4;
    if (active == WRITE_FAIL && produced == 2) return -32;
    if (active == WRITE_ZERO && produced == 2) return 0;
    size_t n = count < 2 ? count : 2;
    if (produced + n > sizeof(output)) return -5;
    memcpy(output + produced, buffer, n);
    produced += n;
    return (long)n;
}

void probe_parse(AuraResult *out, const uint8_t bytes[10], uint32_t length) {
    ++entries;
    /* A skipped/duplicated fragment is detected before giving the fixed answer. */
    if (length != 8 || memcmp(input + 8, bytes, 10) != 0) return;
    out->tag = active == BAD_TAG ? 2 : active == BAD_PAYLOAD ? 1 : 0;
    out->value = 0x01020304;
}

int main(void) {
    const struct { enum mode mode; int code; size_t bytes, calls; } cases[] = {
        {SHORT, 0, 12, 1}, {BAD_TAG, 70, 0, 1}, {BAD_PAYLOAD, 70, 0, 1},
        {READ_FAIL, 70, 0, 0}, {WRITE_FAIL, 70, 2, 1}, {WRITE_ZERO, 70, 2, 1},
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        consumed = produced = read_calls = write_calls = entries = 0;
        memset(output, 0xdd, sizeof(output));
        active = cases[i].mode;
        int code = worker_main();
        if (code != cases[i].code || produced != cases[i].bytes || entries != cases[i].calls ||
            memcmp(output, expected, produced) != 0) {
            fprintf(stderr, "case=%zu exit=%d produced=%zu calls=%zu\n", i, code, produced, entries);
            return 1;
        }
    }
    puts("6/6: fragmented IO including EINTR, bad result tag/value, read error, write error/zero after prefix");
    return 0;
}
