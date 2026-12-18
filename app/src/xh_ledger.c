/*
 * The hash behind the portable core, on the device.
 *
 * Keccak-256 runs on XKCP's assembly permutation (src/xkcp, public domain):
 * about four times faster on this chip than a plain C loop, and Keccak is
 * nearly all a signature costs. SHA-256 is the system's.
 */
#include <string.h>

#include "os.h"
#include "cx.h"

#include "xmss_hash.h"

#define KECCAK_RATE 136

void KeccakP1600_AddBytes(void *state,
                          const unsigned char *data,
                          unsigned int offset,
                          unsigned int length);
void KeccakP1600_AddByte(void *state, unsigned char byte, unsigned int offset);
void KeccakP1600_Permute_24rounds(void *state);
void KeccakP1600_ExtractBytes(const void *state,
                              unsigned char *data,
                              unsigned int offset,
                              unsigned int length);

void xh_init(xh_ctx *ctx, uint8_t hash)
{
    ctx->hash = hash;
    ctx->pos = 0;
    if (hash == XMSS_HASH_SHA256) {
        cx_sha256_init_no_throw(&ctx->u.sha256);
    } else {
        memset(ctx->u.keccak, 0, sizeof(ctx->u.keccak));
    }
}

void xh_update(xh_ctx *ctx, const uint8_t *data, size_t len)
{
    if (ctx->hash == XMSS_HASH_SHA256) {
        if (cx_hash_no_throw((cx_hash_t *) &ctx->u.sha256, 0, data, len, NULL, 0) != CX_OK) {
            THROW(0x6F01);
        }
        return;
    }
    while (len > 0) {
        size_t take = KECCAK_RATE - ctx->pos;
        if (take > len) {
            take = len;
        }
        KeccakP1600_AddBytes(ctx->u.keccak, data, ctx->pos, (unsigned int) take);
        ctx->pos = (uint16_t) (ctx->pos + take);
        data += take;
        len -= take;
        if (ctx->pos == KECCAK_RATE) {
            KeccakP1600_Permute_24rounds(ctx->u.keccak);
            ctx->pos = 0;
        }
    }
}

void xh_final(xh_ctx *ctx, uint8_t out[XMSS_HASH_LEN])
{
    if (ctx->hash == XMSS_HASH_SHA256) {
        if (cx_hash_no_throw((cx_hash_t *) &ctx->u.sha256,
                             CX_LAST,
                             NULL,
                             0,
                             out,
                             XMSS_HASH_LEN) != CX_OK) {
            THROW(0x6F01);
        }
    } else {
        KeccakP1600_AddByte(ctx->u.keccak, 0x01, ctx->pos);
        KeccakP1600_AddByte(ctx->u.keccak, 0x80, KECCAK_RATE - 1);
        KeccakP1600_Permute_24rounds(ctx->u.keccak);
        KeccakP1600_ExtractBytes(ctx->u.keccak, out, 0, XMSS_HASH_LEN);
    }
    /* The state may have held a secret: chain starts are hashed from the seed. */
    explicit_bzero(ctx, sizeof(*ctx));
}
