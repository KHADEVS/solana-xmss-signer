/*
 * The instantiations this project follows. All three are 256-leaf trees over
 * Keccak-256 with 36 chains of 16 positions; they differ in sizes, target sum
 * and the shape of the message hash.
 */
#ifndef XMSS_PROFILES_H
#define XMSS_PROFILES_H

#include "xmss_core.h"

/* solana-xmss 0.1.0 over solana-winternitz 0.3.0: what the vector-xmss
 * verifier pins today. 41-byte key, 1,037-byte signature. The reference
 * samples chain starts at random; here they come from a seed. */
static const xmss_params_t XMSS_BLUESHIFT_03 = {
    XMSS_HASH_KECCAK256, 23, 18, 21, 36, 8, XMSS_MSG_BLUESHIFT_03, XMSS_KDF_BLUESHIFT, 297, 4096};

/* solana-xmss 0.2.0 over solana-winternitz 0.4.0 (open pull request).
 * 50-byte key, 1,437-byte signature, everything derived from a 32-byte seed.
 * One salt in 884,205 is accepted; below the bound, 37.9 on average. */
static const xmss_params_t XMSS_BLUESHIFT_04 = {XMSS_HASH_KECCAK256,   32,  18,
                                                25,                    36,  8,
                                                XMSS_MSG_BLUESHIFT_04, XMSS_KDF_BLUESHIFT,
                                                388,                   1UL << 25};

/* anza-xyz/cryptography#239 (draft) at the 0.3.0 sizes: the instantiation its
 * cross-check with Blueshift's crate used. Formats are not final.
 * Their signer tries up to 2^20 salts. One salt in 111 is accepted at this
 * target, so the first accepted counter is below 4,096 except with
 * probability e^-36.8, and that is all the signer accepts here: the bound is
 * how many accepted salts a host can choose from. */
static const xmss_params_t XMSS_ANZA_DRAFT = {
    XMSS_HASH_KECCAK256, 23, 18, 21, 36, 8, XMSS_MSG_ANZA, XMSS_KDF_ANZA, 297, 4096};

#endif
