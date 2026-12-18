/*
 * The hash the scheme is built on.
 *
 * The core never touches a hash function directly: it goes through these
 * three calls, so the same code runs on a desktop (portable C) and inside a
 * secure element (the vendor's or an assembly implementation).
 *
 * A backend provides "xh_backend.h", which defines `struct xh_ctx`, and the
 * three functions below.
 */
#ifndef XMSS_HASH_H
#define XMSS_HASH_H

#include <stddef.h>
#include <stdint.h>

#define XMSS_HASH_KECCAK256 0 /* Keccak-256 as Ethereum and Solana use it, not SHA3-256 */
#define XMSS_HASH_SHA256 1

#define XMSS_HASH_LEN 32

#include "xh_backend.h"

typedef struct xh_ctx xh_ctx;

void xh_init(xh_ctx *ctx, uint8_t hash);
void xh_update(xh_ctx *ctx, const uint8_t *data, size_t len);
void xh_final(xh_ctx *ctx, uint8_t out[XMSS_HASH_LEN]);

#endif
