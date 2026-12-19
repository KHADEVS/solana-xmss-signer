/*
 * A Squads v4 vote cast by a Vector account, as the device reads it.
 *
 * A Vector account signs 32 bytes: the digest of a whole transaction. A
 * digest tells the person holding the device nothing. So for the one
 * transaction this file knows, the device is not handed a digest. It is told
 * what the vote is, builds the transaction from that, and hashes it itself.
 * What it shows is then all its signature can do: on any other transaction
 * the signature does not verify.
 *
 * The transaction is the one Vector's SDK prepares for a single XMSS signer
 * and one Squads instruction, with nothing before and nothing after:
 *
 *   Verify       the XMSS verifier: the member's vector account, the digest,
 *                the leaf after the one that signs
 *   Advance      Vector: the member's vector account, the last slot
 *   Passthrough  Vector, which runs for the member
 *                  Squads v4 proposal_approve or proposal_reject, no memo:
 *                  the multisig, the member, the proposal
 *
 * The digest is Vector's (sdk/rust/src/execute.rs):
 *
 *   transaction = SHA256(the instructions sysvar, but the Verify's digest
 *                        and signature)
 *   digest      = SHA256(transaction || the member's nonce)
 *
 * and an XMSS key signs SHA256("vector:" || digest).
 *
 * The proposal's address is not given either. It is the address Squads
 * derives from the multisig and the transaction's index, so the device
 * derives it, and can say which transaction of which multisig the vote is
 * for. A wrong bump gives an address where Squads has no proposal.
 *
 * Nothing here is secret, and nothing is trusted: a field that is not what
 * the chain holds (another member, a stale nonce) makes a digest that the
 * chain refuses.
 *
 * Addresses of the programs, lengths and instruction numbers are those of
 * Vector 0.2.0-rc.1 and vector-xmss 0.1.0-rc.1 (key scheme "Blueshift 0.3"),
 * and of the Squads v4 program on mainnet. The test compares every digest
 * with the one Vector's SDK makes.
 */
#ifndef SQUADS_VOTE_H
#define SQUADS_VOTE_H

#include <stddef.h>
#include <stdint.h>

#define SV_ADDRESS_LEN 32
#define SV_DIGEST_LEN 32

/* Length of a signature as the vector-xmss verifier takes one. The digest
 * covers it: a key of another scheme cannot cast this vote. */
#define SV_SIGNATURE_LEN 1037

/* Vector's "never expires". */
#define SV_NEVER UINT64_MAX

typedef struct {
    uint8_t member[SV_ADDRESS_LEN];   /* the vector account that votes */
    uint8_t nonce[SV_DIGEST_LEN];     /* its nonce: the digest it last moved to */
    uint8_t multisig[SV_ADDRESS_LEN]; /* the Squads multisig */
    uint64_t index;                   /* the transaction voted on, as Squads numbers them */
    uint64_t valid_until;             /* the last slot the vote may land in */
    uint8_t bump;                     /* of the proposal's address */
    uint8_t reject;                   /* 0: approve, 1: reject */
} sv_vote_t;

/* A vote as a host sends one:
 * member | nonce | multisig | index BE64 | bump | 0 approve, 1 reject | valid until BE64 */
#define SV_WIRE_LEN (3 * 32 + 8 + 1 + 1 + 8)

#define SV_OK 0
#define SV_MALFORMED 1 /* not SV_WIRE_LEN bytes, or neither an approval nor a rejection */
#define SV_NO_EXPIRY 2 /* valid for ever: a vote that fails could then be sent again by anyone */

/* Reads `in`. Anything but SV_OK leaves no vote to sign. */
int sv_read(const uint8_t *in, size_t len, sv_vote_t *vote);

/* The address of the proposal: Squads' own, for the multisig and the index. */
void sv_proposal(const sv_vote_t *vote, uint8_t proposal[SV_ADDRESS_LEN]);

/* The digest of the transaction that casts `vote` with a signature at `leaf`. */
void sv_digest(const sv_vote_t *vote, uint32_t leaf, uint8_t digest[SV_DIGEST_LEN]);

/* What an XMSS key signs for a Vector digest: SHA256("vector:" || digest). */
void sv_signed(const uint8_t digest[SV_DIGEST_LEN], uint8_t message[SV_DIGEST_LEN]);

/* An address as Solana writes one (base58). `out` takes SV_BASE58_LEN bytes,
 * the end included. Returns the number of characters. */
#define SV_BASE58_LEN 45
size_t sv_base58(const uint8_t in[SV_ADDRESS_LEN], char *out);

/* `value` in decimal. `out` takes SV_DECIMAL_LEN bytes, the end included.
 * Returns the number of characters. */
#define SV_DECIMAL_LEN 21
size_t sv_decimal(uint64_t value, char *out);

#endif
