/* Device hash backend: XKCP's ARMv7-M Keccak-p[1600] and the system SHA-256. */
#ifndef XH_BACKEND_H
#define XH_BACKEND_H

#include <stdint.h>

#include "cx.h"

struct xh_ctx {
    uint8_t hash;
    uint16_t pos; /* bytes absorbed into the current Keccak block */
    union {
        /* XKCP keeps the 200-byte state in an order of its own (bit
         * interleaved): bytes go in and out through its functions only. */
        uint32_t keccak[50];
        cx_sha256_t sha256;
    } u;
};

#endif
