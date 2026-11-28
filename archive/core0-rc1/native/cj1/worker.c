/* Host transport for AURA.CJ1.UIntToken/1. All token decisions are in AURA. */
#include "abi.h"

extern long aura_read(void *buffer, unsigned long count);
extern long aura_write(const void *buffer, unsigned long count);

int worker_main(void) {
    uint8_t request[19];
    size_t size = 0;
    while (size < sizeof(request)) {
        long got = aura_read(request + size, sizeof(request) - size);
        if (got == -4) continue; /* Linux -EINTR */
        if (got < 0) return 70;
        if (got == 0) break;
        size += (size_t)got;
    }

    if (size != 18 || request[0] != 'A' || request[1] != '8' ||
        request[2] != 'R' || request[3] != 'Q' || request[4] != 1 ||
        request[5] != 1 || request[6] > 11 || request[7] != 0) return 64;
    unsigned int n = request[6];
    for (unsigned int i = n == 11 ? 0 : n; i < 10; ++i) {
        if (request[8 + i] != 0) return 64;
    }

    AuraResult result = {0xff, UINT32_MAX};
    AURA_PARSE(&result, request + 8, n);
    if (result.tag > 1 || (result.tag == 1 && result.value != 0)) return 70;

    uint8_t response[12];
    response[0] = 'A';
    response[1] = '8';
    response[2] = 'R';
    response[3] = 'S';
    response[4] = 1;
    response[5] = 1;
    response[6] = result.tag;
    response[7] = 0;
    for (unsigned int i = 0; i < 4; ++i) {
        response[8 + i] = (uint8_t)(result.value >> (8 * i));
    }
    size = 0;
    while (size < sizeof(response)) {
        long sent = aura_write(response + size, sizeof(response) - size);
        if (sent == -4) continue;
        if (sent <= 0) return 70;
        size += (size_t)sent;
    }
    return 0;
}
