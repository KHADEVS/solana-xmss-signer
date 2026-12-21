/*
 * What the transactions of a Vector account that the device reads have in
 * common. Internal to core/: squads_vote.c and vector_migrate.c build on it.
 *
 * They are the transactions Vector's SDK prepares for a single XMSS signer
 * and one instruction run for its account, with nothing before, and after
 * it nothing or one instruction that the account does not sign:
 *
 *   Verify       the XMSS verifier: the vector account, the digest, the leaf
 *                after the one that signs
 *   Advance      Vector: the vector account, the last slot
 *   Passthrough  Vector, which runs the one instruction for the account
 *   (one more)   for the caller to put
 *
 * The digest is Vector's (sdk/rust/src/execute.rs):
 *
 *   transaction = SHA256(the instructions sysvar, but the Verify's digest
 *                        and signature)
 *   digest      = SHA256(transaction || the account's nonce)
 *
 * The sysvar: the number of instructions and where each starts, the
 * instructions, the index of the running one. An instruction: the number of
 * its accounts, the flags and address of each, the program, the length of
 * the data, the data. Every number 16 bits, little-endian.
 *
 * Addresses, lengths and instruction numbers are those of Vector 0.2.0-rc.2
 * and vector-xmss 0.1.0-rc.2 (key scheme "Blueshift 0.3").
 */
#ifndef VECTOR_PARTS_H
#define VECTOR_PARTS_H

#include <stdint.h>

#include "xmss_hash.h"

#define VX_ADDRESS_LEN 32
#define VX_DIGEST_LEN 32
/* Length of a signature as the vector-xmss verifier takes one. */
#define VX_SIGNATURE_LEN 1037

extern const uint8_t VX_VECTOR[VX_ADDRESS_LEN];        /* the Vector program */
extern const uint8_t VX_XMSS_VERIFIER[VX_ADDRESS_LEN]; /* the verifier of vector-xmss */

/* An account's flags in the instructions sysvar, as the whole transaction
 * has them. The vector account does not sign: Vector gives it its signature
 * when it runs the instruction. Whoever pays signs, and is written. */
#define VX_READ_ONLY 0
#define VX_WRITABLE 2
#define VX_PAYER 3

/* The instruction the Passthrough runs, and whether another follows. */
typedef struct {
    uint8_t accounts; /* its accounts, its program not counted */
    uint8_t signer;   /* which of them is the vector account, which signs */
    uint16_t data;    /* the length of its data */
    uint8_t after;    /* the instructions after the Passthrough: 0 or 1 */
    uint8_t payer;    /* which of them is who pays, if it signs this one too:
                       * an account after the signer, or 0 for none */
} vx_shape_t;

void vx_put8(xh_ctx *h, uint8_t v);
void vx_put16(xh_ctx *h, uint16_t v);
void vx_put64(xh_ctx *h, uint64_t v);
void vx_put_account(xh_ctx *h, uint8_t flags, const uint8_t address[VX_ADDRESS_LEN]);

/* Starts the hash: where the instructions are, the Verify with a signature
 * at `leaf`, the Advance, and the start of the Passthrough: the sysvar and
 * `account` itself are put here, the program and the accounts of the
 * instruction it runs are for the caller. */
void vx_begin(xh_ctx *h, const vx_shape_t *shape, const uint8_t account[VX_ADDRESS_LEN],
              uint32_t leaf, uint64_t valid_until);

/* After the Passthrough's accounts: its program and its data, up to the data
 * of the instruction it runs, which the caller puts, and after it the
 * instruction that follows, if the shape has one. */
void vx_run(xh_ctx *h, const vx_shape_t *shape);

/* Ends the hash: the instruction that runs when the digest is checked, then
 * the account's nonce. */
void vx_end(xh_ctx *h, const uint8_t nonce[VX_DIGEST_LEN], uint8_t digest[VX_DIGEST_LEN]);

/* What an XMSS key signs for a digest: SHA256("vector:" || digest). */
void vx_signed(const uint8_t digest[VX_DIGEST_LEN], uint8_t message[VX_DIGEST_LEN]);

#endif
