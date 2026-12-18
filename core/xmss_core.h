/*
 * Generalized XMSS with target-sum Winternitz (Drake, Khovratovich, Kudinov,
 * Wagner, "Hash-Based Multi-Signatures for Post-Quantum Ethereum",
 * https://eprint.iacr.org/2025/055), as the Solana ecosystem instantiates it.
 *
 * Several instantiations exist and they are still moving, so nothing here is
 * a constant: a parameter set (`xmss_params_t`) selects the hash, the sizes,
 * the target sum, the shape of the message hash and the key derivation.
 * Ready-made sets are in xmss_profiles.h.
 *
 * The code is split by who may run it:
 *   - "secret side": needs the seed. Runs inside the signing device only.
 *   - "public side": needs only the public parameter P. Runs anywhere.
 *
 * No allocation, no global state, no I/O. Sizes are bounded by the XMSS_MAX_*
 * constants so every buffer can live on a small stack.
 *
 * The one rule this file cannot enforce: a leaf must sign at most one
 * (message, salt) pair, ever. The caller owns that state and must make it
 * durable before a single signature byte leaves the device.
 */
#ifndef XMSS_CORE_H
#define XMSS_CORE_H

#include <stddef.h>
#include <stdint.h>

#include "xmss_hash.h"

#define XMSS_MAX_N 32      /* chain element, leaf and node length */
#define XMSS_MAX_PARAM 32  /* public parameter P */
#define XMSS_MAX_SALT 32   /* salt (signing randomness) */
#define XMSS_MAX_CHAINS 36 /* v */
#define XMSS_MAX_HEIGHT 16 /* h */
#define XMSS_TOP 15        /* 2^w - 1 with w = 4: the last position of a chain */
#define XMSS_SEED_LEN 32   /* seed of the Blueshift derivation */

/* How the message hash is laid out: H(salt || P || tweak || message). */
#define XMSS_MSG_BLUESHIFT_03 0 /* tweak = 02 || leaf LE32;            digits low nibble first  */
#define XMSS_MSG_BLUESHIFT_04 1 /* tweak = 02 || leaf LE32 || T LE16;  digits low nibble first  */
#define XMSS_MSG_ANZA 2         /* tweak = 02 || leaf BE32;            digits high nibble first */

/* How chain starts (and the salt base) come out of the secret. */
#define XMSS_KDF_BLUESHIFT 0 /* solana-winternitz 0.4.0: everything from a 32-byte seed */
#define XMSS_KDF_ANZA 1      /* anza-xyz/cryptography#239: P is given, the seed is n bytes */
#define XMSS_KDF_RAW 2       /* chain starts given as they are (tests of the 0.3.0 vectors) */

typedef struct {
    uint8_t hash;        /* XMSS_HASH_* */
    uint8_t n;           /* bytes of a chain element, a leaf, a node */
    uint8_t param_len;   /* bytes of P */
    uint8_t salt_len;    /* bytes of the salt */
    uint8_t chains;      /* v: one 4-bit digit per chain */
    uint8_t height;      /* h: the tree has 2^h leaves */
    uint8_t msg_hash;    /* XMSS_MSG_* */
    uint8_t kdf;         /* XMSS_KDF_* */
    uint16_t target;     /* T: a salt is accepted iff the digits sum to T */
    uint32_t max_trials; /* K: salts a signer may try for one leaf */
} xmss_params_t;

/* 1 if the set is one this code can run, 0 otherwise. Check once, up front. */
int xmss_params_ok(const xmss_params_t *p);

/* Lengths that follow from a parameter set. */
size_t xmss_elements_len(const xmss_params_t *p); /* chains * n */
size_t xmss_sig_len(const xmss_params_t *p);      /* 4 + salt + elements + h * n */
size_t xmss_pk_len(const xmss_params_t *p);       /* n + param_len: root || P */

/* ------------------------------------------------------------------------
 * Secret side
 * --------------------------------------------------------------------- */

/* P from the seed. XMSS_KDF_BLUESHIFT only; returns 0 for another KDF, where
 * P is an input of its own. */
int xmss_derive_parameter(const xmss_params_t *p, const uint8_t *secret, uint8_t *param);

/* The public leaf of one-time key `leaf`: its `chains` chains walked to the
 * end and hashed together. About chains * 16 hashes. */
void xmss_leaf(const xmss_params_t *p, const uint8_t *secret, const uint8_t *param, uint32_t leaf,
               uint8_t *out);

/* The salt base R0 for (leaf, message). The salt of a signature is R0 + c for
 * the first counter c that the encoding accepts: see xmss_salt_add. R0 is a
 * secret-keyed function of the leaf and the message, so it is fixed once the
 * leaf is reserved for that message, and nobody can predict it before.
 * Returns 0 if the KDF has no salt base (XMSS_KDF_RAW). */
int xmss_salt_base(const xmss_params_t *p, const uint8_t *secret, const uint8_t *param,
                   uint32_t leaf, const uint8_t *msg, size_t msg_len, uint8_t *r0);

/* Chain `chain` of `leaf`, opened at position `digit`: one element of a
 * signature. `digit` comes from xmss_codeword. */
void xmss_sign_element(const xmss_params_t *p, const uint8_t *secret, const uint8_t *param,
                       uint32_t leaf, uint8_t chain, uint8_t digit, uint8_t *out);

/* ------------------------------------------------------------------------
 * Public side
 * --------------------------------------------------------------------- */

/* salt = r0 + c, both read as big-endian integers of `len` bytes. */
void xmss_salt_add(const uint8_t *r0, size_t len, uint32_t c, uint8_t *salt);

/* The codeword of `msg` at `leaf` under `salt`: `chains` digits in x.
 * Returns 1 if the digits sum to T (the salt is accepted), 0 otherwise. */
int xmss_codeword(const xmss_params_t *p, const uint8_t *param, uint32_t leaf,
                  const uint8_t *salt, const uint8_t *msg, size_t msg_len, uint8_t *x);

/* Walk `value` along chain `chain` of `leaf` from position `from` to `to`. */
void xmss_chain(const xmss_params_t *p, const uint8_t *param, uint32_t leaf, uint8_t chain,
                uint8_t from, uint8_t to, uint8_t *value);

/* Merkle node at `level` >= 1 from its two children. */
void xmss_node(const xmss_params_t *p, const uint8_t *param, uint8_t level, uint32_t index,
               const uint8_t *left, const uint8_t *right, uint8_t *out);

/* ---- the Merkle tree, as a level-major array of nodes: the 2^h leaves
 * first, then each level above, the root last. ---- */

/* Number of nodes of the whole tree: 2^(h+1) - 1. */
size_t xmss_tree_nodes(const xmss_params_t *p);

/* Where level `level` starts in a level-major node array (leaves first,
 * root last), counted in nodes. */
size_t xmss_tree_level(const xmss_params_t *p, uint8_t level);

/* Fill the levels above the leaves. `nodes` holds xmss_tree_nodes(p) * n
 * bytes; its first 2^h nodes are the leaves, already written. */
void xmss_tree_build(const xmss_params_t *p, const uint8_t *param, uint8_t *nodes);

/* The authentication path of `leaf`: h siblings, level 0 first. */
void xmss_tree_path(const xmss_params_t *p, const uint8_t *nodes, uint32_t leaf, uint8_t *path);

/* The leaf a one-time signature (salt, elements) commits to for `msg`.
 * Returns 0 if the encoding refuses the salt. */
int xmss_leaf_from_sig(const xmss_params_t *p, const uint8_t *param, uint32_t leaf,
                       const uint8_t *salt, const uint8_t *elements, const uint8_t *msg,
                       size_t msg_len, uint8_t *out);

/* Verify `sig` = leaf BE32 || salt || elements || path over `msg` under
 * (root, P). Returns 1 and the leaf it was signed at, or 0. Stateless: the
 * application decides which leaves it still accepts. */
int xmss_verify(const xmss_params_t *p, const uint8_t *root, const uint8_t *param,
                const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len,
                uint32_t *leaf);

#endif
