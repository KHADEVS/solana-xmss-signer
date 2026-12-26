/*
 * Portable Keccak-256 and SHA-256 behind the xh_* interface.
 * Written for clarity, not speed: the device build replaces this file.
 */
#include <string.h>

#include "xmss_hash.h"

/* ---- Keccak-f[1600], rate 136 bytes, Keccak padding (0x01 ... 0x80) ---- */

#define KECCAK_RATE 136
#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

static const uint8_t KECCAK_ROT[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                       27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};

static const uint8_t KECCAK_PIL[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                       15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

/* After tiny_sha3 (https://github.com/mjosaarinen/tiny_sha3), Copyright (c) 2015
 * Markku-Juhani O. Saarinen, MIT License: see ../../NOTICE. */
static void keccak_f(uint64_t st[25])
{
    uint64_t t, bc[5];
    int i, j, r;

    for (r = 0; r < 24; r++) {
        for (i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        t = st[1];
        for (i = 0; i < 24; i++) {
            j = KECCAK_PIL[i];
            bc[0] = st[j];
            st[j] = ROTL64(t, KECCAK_ROT[i]);
            t = bc[0];
        }
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= KECCAK_RC[r];
    }
}

static void keccak_xor_byte(uint64_t st[25], unsigned pos, uint8_t b)
{
    st[pos / 8] ^= (uint64_t) b << (8 * (pos % 8));
}

/* ---- SHA-256 ---- */

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static void sha256_block(uint32_t h[8], const uint8_t b[64])
{
    uint32_t w[64], s[8], t1, t2;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t) b[4 * i] << 24) | ((uint32_t) b[4 * i + 1] << 16) |
               ((uint32_t) b[4 * i + 2] << 8) | (uint32_t) b[4 * i + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROTR32(w[i - 15], 7) ^ ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROTR32(w[i - 2], 17) ^ ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(s, h, sizeof(s));
    for (i = 0; i < 64; i++) {
        uint32_t e1 = ROTR32(s[4], 6) ^ ROTR32(s[4], 11) ^ ROTR32(s[4], 25);
        uint32_t ch = (s[4] & s[5]) ^ (~s[4] & s[6]);
        uint32_t e0 = ROTR32(s[0], 2) ^ ROTR32(s[0], 13) ^ ROTR32(s[0], 22);
        uint32_t maj = (s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]);
        t1 = s[7] + e1 + ch + SHA256_K[i] + w[i];
        t2 = e0 + maj;
        s[7] = s[6];
        s[6] = s[5];
        s[5] = s[4];
        s[4] = s[3] + t1;
        s[3] = s[2];
        s[2] = s[1];
        s[1] = s[0];
        s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) {
        h[i] += s[i];
    }
}

/* ---- xh_* ---- */

void xh_init(xh_ctx *ctx, uint8_t hash)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    memset(ctx, 0, sizeof(*ctx));
    ctx->hash = hash;
    if (hash == XMSS_HASH_SHA256) {
        memcpy(ctx->u.sha256.h, iv, sizeof(iv));
    }
}

void xh_update(xh_ctx *ctx, const uint8_t *data, size_t len)
{
    size_t i;

    if (ctx->hash == XMSS_HASH_SHA256) {
        for (i = 0; i < len; i++) {
            ctx->u.sha256.buf[ctx->u.sha256.pos++] = data[i];
            if (ctx->u.sha256.pos == 64) {
                sha256_block(ctx->u.sha256.h, ctx->u.sha256.buf);
                ctx->u.sha256.pos = 0;
            }
        }
        ctx->u.sha256.len += len;
        return;
    }
    for (i = 0; i < len; i++) {
        keccak_xor_byte(ctx->u.keccak.st, ctx->u.keccak.pos++, data[i]);
        if (ctx->u.keccak.pos == KECCAK_RATE) {
            keccak_f(ctx->u.keccak.st);
            ctx->u.keccak.pos = 0;
        }
    }
}

void xh_final(xh_ctx *ctx, uint8_t out[XMSS_HASH_LEN])
{
    int i;

    if (ctx->hash == XMSS_HASH_SHA256) {
        uint64_t bits = ctx->u.sha256.len * 8;
        uint8_t pad = 0x80;
        uint8_t zero = 0;
        uint8_t lenb[8];

        for (i = 0; i < 8; i++) {
            lenb[i] = (uint8_t) (bits >> (56 - 8 * i));
        }
        xh_update(ctx, &pad, 1);
        while (ctx->u.sha256.pos != 56) {
            xh_update(ctx, &zero, 1);
        }
        xh_update(ctx, lenb, 8);
        for (i = 0; i < 8; i++) {
            out[4 * i] = (uint8_t) (ctx->u.sha256.h[i] >> 24);
            out[4 * i + 1] = (uint8_t) (ctx->u.sha256.h[i] >> 16);
            out[4 * i + 2] = (uint8_t) (ctx->u.sha256.h[i] >> 8);
            out[4 * i + 3] = (uint8_t) ctx->u.sha256.h[i];
        }
        memset(ctx, 0, sizeof(*ctx));
        return;
    }
    keccak_xor_byte(ctx->u.keccak.st, ctx->u.keccak.pos, 0x01);
    keccak_xor_byte(ctx->u.keccak.st, KECCAK_RATE - 1, 0x80);
    keccak_f(ctx->u.keccak.st);
    for (i = 0; i < XMSS_HASH_LEN; i++) {
        out[i] = (uint8_t) (ctx->u.keccak.st[i / 8] >> (8 * (i % 8)));
    }
    memset(ctx, 0, sizeof(*ctx));
}
