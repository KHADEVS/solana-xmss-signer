/* Portable hash backend: plain C, for desktop builds and tests. */
#ifndef XH_BACKEND_H
#define XH_BACKEND_H

#include <stdint.h>

struct xh_ctx {
    uint8_t hash;
    union {
        struct {
            uint64_t st[25];
            unsigned pos;
        } keccak;
        struct {
            uint32_t h[8];
            uint64_t len;
            uint8_t buf[64];
            unsigned pos;
        } sha256;
    } u;
};

#endif
