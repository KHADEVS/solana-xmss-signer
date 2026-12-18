#include <string.h>

#include "xmss_core.h"

/* Roles of a hash call (DKKW25 section 7.1), first byte of each tweak. */
#define ROLE_CHAIN 0
#define ROLE_TREE 1
#define ROLE_MESSAGE 2
/* anza-xyz/cryptography#239 key derivation. */
#define ROLE_ANZA_CHAIN_SECRET 3
#define ROLE_ANZA_RANDOMNESS 4

/* solana-winternitz 0.4.0 prefixes every derivation input with this, after the seed. */
static const uint8_t BLUESHIFT_DERIVE[] = "solana-winternitz/derive";
/* Ours: the salt base, which the reference draws at random instead. */
static const uint8_t SALT_BASE[] = "xmss-signer/salt-base/v1";

static void put_be32(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t) (v >> 24);
    out[1] = (uint8_t) (v >> 16);
    out[2] = (uint8_t) (v >> 8);
    out[3] = (uint8_t) v;
}

static void put_le32(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t) v;
    out[1] = (uint8_t) (v >> 8);
    out[2] = (uint8_t) (v >> 16);
    out[3] = (uint8_t) (v >> 24);
}

/* Overwrite without letting the compiler drop the store. */
static void wipe(void *buf, size_t len)
{
    volatile uint8_t *b = (volatile uint8_t *) buf;
    while (len--) {
        *b++ = 0;
    }
}

int xmss_params_ok(const xmss_params_t *p)
{
    if (p->hash != XMSS_HASH_KECCAK256 && p->hash != XMSS_HASH_SHA256) {
        return 0;
    }
    if (p->n < 16 || p->n > XMSS_MAX_N || p->n > XMSS_HASH_LEN) {
        return 0;
    }
    if (p->param_len < 1 || p->param_len > XMSS_MAX_PARAM) {
        return 0;
    }
    /* The counter of the salt search must fit in the salt. */
    if (p->salt_len < 4 || p->salt_len > XMSS_MAX_SALT) {
        return 0;
    }
    /* One digit per chain, two digits per byte of a 32-byte digest. */
    if (p->chains < 1 || p->chains > XMSS_MAX_CHAINS || p->chains > 2 * XMSS_HASH_LEN) {
        return 0;
    }
    if (p->height < 1 || p->height > XMSS_MAX_HEIGHT) {
        return 0;
    }
    if (p->target > (uint16_t) p->chains * XMSS_TOP) {
        return 0;
    }
    if (p->max_trials == 0) {
        return 0;
    }
    if (p->msg_hash > XMSS_MSG_ANZA || p->kdf > XMSS_KDF_RAW) {
        return 0;
    }
    return 1;
}

size_t xmss_elements_len(const xmss_params_t *p)
{
    return (size_t) p->chains * p->n;
}

size_t xmss_sig_len(const xmss_params_t *p)
{
    return 4 + p->salt_len + xmss_elements_len(p) + (size_t) p->height * p->n;
}

size_t xmss_pk_len(const xmss_params_t *p)
{
    return (size_t) p->n + p->param_len;
}

/* ---- key derivation ---------------------------------------------------- */

/* H(seed || tag || 00 || T LE16 || height || a || b), solana-winternitz 0.4.0's
 * `derive` when the tag is BLUESHIFT_DERIVE. */
static void blueshift_derive(const xmss_params_t *p, const uint8_t *seed, const uint8_t *tag,
                             size_t tag_len, const uint8_t *a, size_t a_len, const uint8_t *b,
                             size_t b_len, uint8_t out[XMSS_HASH_LEN])
{
    xh_ctx ctx;
    uint8_t domain[4];

    domain[0] = 0; /* the target-sum encoding */
    domain[1] = (uint8_t) p->target;
    domain[2] = (uint8_t) (p->target >> 8);
    domain[3] = p->height;
    xh_init(&ctx, p->hash);
    xh_update(&ctx, seed, XMSS_SEED_LEN);
    xh_update(&ctx, tag, tag_len);
    xh_update(&ctx, domain, sizeof(domain));
    if (a_len) {
        xh_update(&ctx, a, a_len);
    }
    if (b_len) {
        xh_update(&ctx, b, b_len);
    }
    xh_final(&ctx, out);
}

int xmss_derive_parameter(const xmss_params_t *p, const uint8_t *secret, uint8_t *param)
{
    uint8_t h[XMSS_HASH_LEN];

    if (p->kdf != XMSS_KDF_BLUESHIFT) {
        return 0;
    }
    blueshift_derive(p, secret, BLUESHIFT_DERIVE, sizeof(BLUESHIFT_DERIVE) - 1, NULL, 0, NULL, 0,
                     h);
    memcpy(param, h, p->param_len);
    return 1;
}

/* The secret start of chain `chain` of `leaf`. */
static void chain_start(const xmss_params_t *p, const uint8_t *secret, const uint8_t *param,
                        uint32_t leaf, uint8_t chain, uint8_t *out)
{
    uint8_t h[XMSS_HASH_LEN];
    uint8_t in[6];
    xh_ctx ctx;

    switch (p->kdf) {
        case XMSS_KDF_BLUESHIFT:
            put_be32(in, leaf);
            in[4] = chain;
            blueshift_derive(p, secret, BLUESHIFT_DERIVE, sizeof(BLUESHIFT_DERIVE) - 1, in, 5,
                             NULL, 0, h);
            break;
        case XMSS_KDF_ANZA:
            in[0] = ROLE_ANZA_CHAIN_SECRET;
            put_be32(in + 1, leaf);
            in[5] = chain;
            xh_init(&ctx, p->hash);
            xh_update(&ctx, param, p->param_len);
            xh_update(&ctx, in, 6);
            xh_update(&ctx, secret, p->n);
            xh_final(&ctx, h);
            break;
        default: /* XMSS_KDF_RAW: leaf-major, chain-major */
            memcpy(out, secret + ((size_t) leaf * p->chains + chain) * p->n, p->n);
            return;
    }
    memcpy(out, h, p->n);
    wipe(h, sizeof(h));
}

int xmss_salt_base(const xmss_params_t *p, const uint8_t *secret, const uint8_t *param,
                   uint32_t leaf, const uint8_t *msg, size_t msg_len, uint8_t *r0)
{
    uint8_t h[XMSS_HASH_LEN];
    uint8_t in[5];
    xh_ctx ctx;

    switch (p->kdf) {
        case XMSS_KDF_BLUESHIFT:
            put_be32(in, leaf);
            blueshift_derive(p, secret, SALT_BASE, sizeof(SALT_BASE) - 1, in, 4, msg, msg_len, h);
            break;
        case XMSS_KDF_ANZA:
            in[0] = ROLE_ANZA_RANDOMNESS;
            put_be32(in + 1, leaf);
            xh_init(&ctx, p->hash);
            xh_update(&ctx, param, p->param_len);
            xh_update(&ctx, in, 5);
            xh_update(&ctx, secret, p->n);
            xh_update(&ctx, msg, msg_len);
            xh_final(&ctx, h);
            break;
        default:
            return 0;
    }
    memcpy(r0, h, p->salt_len);
    wipe(h, sizeof(h));
    return 1;
}

/* ---- the scheme -------------------------------------------------------- */

void xmss_salt_add(const uint8_t *r0, size_t len, uint32_t c, uint8_t *salt)
{
    size_t i = len;
    uint32_t carry = c;

    while (i-- > 0) {
        carry += r0[i];
        salt[i] = (uint8_t) carry;
        carry >>= 8;
    }
}

void xmss_chain(const xmss_params_t *p, const uint8_t *param, uint32_t leaf, uint8_t chain,
                uint8_t from, uint8_t to, uint8_t *value)
{
    uint8_t tweak[7];
    uint8_t h[XMSS_HASH_LEN];
    xh_ctx ctx;
    uint8_t k;

    tweak[0] = ROLE_CHAIN;
    put_be32(tweak + 1, leaf);
    tweak[5] = chain;
    for (k = from; k < to; k++) {
        /* The step that enters position k + 1 carries k + 1 in its tweak. */
        tweak[6] = (uint8_t) (k + 1);
        xh_init(&ctx, p->hash);
        xh_update(&ctx, param, p->param_len);
        xh_update(&ctx, tweak, sizeof(tweak));
        xh_update(&ctx, value, p->n);
        xh_final(&ctx, h);
        memcpy(value, h, p->n);
    }
    wipe(h, sizeof(h));
}

static void tree_tweak(uint8_t tweak[6], uint8_t level, uint32_t index)
{
    tweak[0] = ROLE_TREE;
    tweak[1] = level;
    put_be32(tweak + 2, index);
}

void xmss_node(const xmss_params_t *p, const uint8_t *param, uint8_t level, uint32_t index,
               const uint8_t *left, const uint8_t *right, uint8_t *out)
{
    uint8_t tweak[6];
    uint8_t h[XMSS_HASH_LEN];
    xh_ctx ctx;

    tree_tweak(tweak, level, index);
    xh_init(&ctx, p->hash);
    xh_update(&ctx, param, p->param_len);
    xh_update(&ctx, tweak, sizeof(tweak));
    xh_update(&ctx, left, p->n);
    xh_update(&ctx, right, p->n);
    xh_final(&ctx, h);
    memcpy(out, h, p->n);
}

size_t xmss_tree_nodes(const xmss_params_t *p)
{
    return ((size_t) 2 << p->height) - 1;
}

size_t xmss_tree_level(const xmss_params_t *p, uint8_t level)
{
    return ((size_t) 2 << p->height) - ((size_t) 2 << (p->height - level));
}

void xmss_tree_build(const xmss_params_t *p, const uint8_t *param, uint8_t *nodes)
{
    uint8_t level;

    for (level = 1; level <= p->height; level++) {
        size_t below = xmss_tree_level(p, (uint8_t) (level - 1));
        size_t here = xmss_tree_level(p, level);
        size_t count = (size_t) 1 << (p->height - level);
        size_t i;

        for (i = 0; i < count; i++) {
            xmss_node(p, param, level, (uint32_t) i, nodes + (below + 2 * i) * p->n,
                      nodes + (below + 2 * i + 1) * p->n, nodes + (here + i) * p->n);
        }
    }
}

void xmss_tree_path(const xmss_params_t *p, const uint8_t *nodes, uint32_t leaf, uint8_t *path)
{
    uint8_t level;

    for (level = 0; level < p->height; level++) {
        size_t sibling = ((size_t) leaf >> level) ^ 1;
        memcpy(path + (size_t) level * p->n, nodes + (xmss_tree_level(p, level) + sibling) * p->n,
               p->n);
    }
}

/* A leaf is the hash of its chain ends, fed one at a time so that no buffer
 * ever holds them all. */
static void leaf_begin(const xmss_params_t *p, const uint8_t *param, uint32_t leaf, xh_ctx *ctx)
{
    uint8_t tweak[6];

    tree_tweak(tweak, 0, leaf);
    xh_init(ctx, p->hash);
    xh_update(ctx, param, p->param_len);
    xh_update(ctx, tweak, sizeof(tweak));
}

static void leaf_end(const xmss_params_t *p, xh_ctx *ctx, uint8_t *out)
{
    uint8_t h[XMSS_HASH_LEN];

    xh_final(ctx, h);
    memcpy(out, h, p->n);
}

void xmss_leaf(const xmss_params_t *p, const uint8_t *secret, const uint8_t *param, uint32_t leaf,
               uint8_t *out)
{
    xh_ctx ctx;
    uint8_t value[XMSS_MAX_N];
    uint8_t i;

    leaf_begin(p, param, leaf, &ctx);
    for (i = 0; i < p->chains; i++) {
        chain_start(p, secret, param, leaf, i, value);
        xmss_chain(p, param, leaf, i, 0, XMSS_TOP, value);
        xh_update(&ctx, value, p->n);
    }
    leaf_end(p, &ctx, out);
    /* A chain end is public, but the buffer held a secret start first. */
    wipe(value, sizeof(value));
}

void xmss_sign_element(const xmss_params_t *p, const uint8_t *secret, const uint8_t *param,
                       uint32_t leaf, uint8_t chain, uint8_t digit, uint8_t *out)
{
    uint8_t value[XMSS_MAX_N];

    chain_start(p, secret, param, leaf, chain, value);
    xmss_chain(p, param, leaf, chain, 0, digit, value);
    memcpy(out, value, p->n);
    wipe(value, sizeof(value));
}

int xmss_codeword(const xmss_params_t *p, const uint8_t *param, uint32_t leaf,
                  const uint8_t *salt, const uint8_t *msg, size_t msg_len, uint8_t *x)
{
    uint8_t tweak[7];
    size_t tweak_len = 5;
    uint8_t digest[XMSS_HASH_LEN];
    xh_ctx ctx;
    uint16_t sum = 0;
    uint8_t i;

    tweak[0] = ROLE_MESSAGE;
    if (p->msg_hash == XMSS_MSG_ANZA) {
        put_be32(tweak + 1, leaf);
    } else {
        put_le32(tweak + 1, leaf);
        if (p->msg_hash == XMSS_MSG_BLUESHIFT_04) {
            /* The target sum is hashed too: the codewords of one T are not
             * those of another. */
            tweak[5] = (uint8_t) p->target;
            tweak[6] = (uint8_t) (p->target >> 8);
            tweak_len = 7;
        }
    }
    xh_init(&ctx, p->hash);
    xh_update(&ctx, salt, p->salt_len);
    xh_update(&ctx, param, p->param_len);
    xh_update(&ctx, tweak, tweak_len);
    xh_update(&ctx, msg, msg_len);
    xh_final(&ctx, digest);

    for (i = 0; i < p->chains; i++) {
        uint8_t shift;
        if (p->msg_hash == XMSS_MSG_ANZA) {
            shift = (uint8_t) (4 * (1 - (i % 2))); /* high nibble first */
        } else {
            shift = (uint8_t) (4 * (i % 2)); /* low nibble first */
        }
        x[i] = (uint8_t) ((digest[i / 2] >> shift) & 0x0f);
        sum = (uint16_t) (sum + x[i]);
    }
    return sum == p->target;
}

int xmss_leaf_from_sig(const xmss_params_t *p, const uint8_t *param, uint32_t leaf,
                       const uint8_t *salt, const uint8_t *elements, const uint8_t *msg,
                       size_t msg_len, uint8_t *out)
{
    uint8_t x[XMSS_MAX_CHAINS];
    uint8_t value[XMSS_MAX_N];
    xh_ctx ctx;
    uint8_t i;

    if (!xmss_codeword(p, param, leaf, salt, msg, msg_len, x)) {
        return 0;
    }
    leaf_begin(p, param, leaf, &ctx);
    for (i = 0; i < p->chains; i++) {
        memcpy(value, elements + (size_t) i * p->n, p->n);
        xmss_chain(p, param, leaf, i, x[i], XMSS_TOP, value);
        xh_update(&ctx, value, p->n);
    }
    leaf_end(p, &ctx, out);
    return 1;
}

int xmss_verify(const xmss_params_t *p, const uint8_t *root, const uint8_t *param,
                const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len,
                uint32_t *leaf_out)
{
    uint8_t current[XMSS_MAX_N];
    const uint8_t *salt, *elements, *path;
    uint32_t leaf;
    uint8_t l;

    if (sig_len != xmss_sig_len(p)) {
        return 0;
    }
    leaf = ((uint32_t) sig[0] << 24) | ((uint32_t) sig[1] << 16) | ((uint32_t) sig[2] << 8) |
           (uint32_t) sig[3];
    if ((leaf >> p->height) != 0) {
        return 0;
    }
    salt = sig + 4;
    elements = salt + p->salt_len;
    path = elements + xmss_elements_len(p);
    if (!xmss_leaf_from_sig(p, param, leaf, salt, elements, msg, msg_len, current)) {
        return 0;
    }
    for (l = 0; l < p->height; l++) {
        const uint8_t *sibling = path + (size_t) l * p->n;
        uint8_t level = (uint8_t) (l + 1);
        uint32_t index = leaf >> level;
        if (((leaf >> l) & 1) == 0) {
            xmss_node(p, param, level, index, current, sibling, current);
        } else {
            xmss_node(p, param, level, index, sibling, current, current);
        }
    }
    if (memcmp(current, root, p->n) != 0) {
        return 0;
    }
    if (leaf_out) {
        *leaf_out = leaf;
    }
    return 1;
}
