/*
 * A Vector account that moves to another XMSS key, as the device reads it.
 *
 * A key has 256 leaves, and its last one is for this: Vector's `Migrate`
 * names another key for the account, which keeps its address and all it
 * holds or controls. It is the signature of an account that matters most,
 * since whoever is named owns the account afterwards. So the device is not
 * handed a digest for it, and not the new key either. It is told which
 * account moves, builds the transaction and hashes it itself, and the new
 * key is one of its own: the caller gives the public key the device computed
 * for another tree of the same seed.
 *
 * The transaction is the one Vector's SDK prepares for a single XMSS signer,
 * the `Migrate`, and after it the `Initialize` that brings the key
 * (vector_parts.h):
 *
 *   Verify, Advance
 *   Passthrough  Vector, which runs for the account
 *                  Vector's own Migrate: the account, the new key's verifier,
 *                  who pays, the system program; the length of the key's
 *                  state, SHA256(verifier || key)
 *   Initialize   Vector: who pays, the account, the system program, the
 *                verifier; the length of the state, the key
 *
 * Both in one transaction, as Vector's Readme asks: "A key its verifier
 * refuses then fails the whole transaction, and the account keeps its key.
 * Named alone, it waits for a key that never lands." The new key is an XMSS
 * key of the same verifier, starting at its leaf 0.
 *
 * Whoever pays is named in what is signed, in the `Migrate` and in the
 * `Initialize`, so no one else can send the transaction. It pays the rent
 * of a longer account, if the new key makes it longer, and has no other
 * part.
 *
 * The test compares every digest with the one Vector's SDK makes.
 */
#ifndef VECTOR_MIGRATE_H
#define VECTOR_MIGRATE_H

#include <stddef.h>
#include <stdint.h>

#define VM_ADDRESS_LEN 32
#define VM_DIGEST_LEN 32
/* An XMSS public key as vector-xmss takes one: the root, then the parameter. */
#define VM_PUBLIC_KEY_LEN 41
/* Length of a signature as the vector-xmss verifier takes one: the
 * transaction names it, so only a key whose signatures are that long can
 * sign the migration. */
#define VM_SIGNATURE_LEN 1037

typedef struct {
    uint8_t account[VM_ADDRESS_LEN]; /* the vector account that moves */
    uint8_t nonce[VM_DIGEST_LEN];    /* its nonce: the digest it last moved to */
    uint8_t payer[VM_ADDRESS_LEN];   /* who sends the transaction and pays for it */
    uint64_t valid_until;            /* the last slot the migration may land in */
} vm_migration_t;

/* A migration as a host sends one: account | nonce | payer | valid until BE64 */
#define VM_WIRE_LEN (3 * 32 + 8)

#define VM_OK 0
#define VM_MALFORMED 1 /* not VM_WIRE_LEN bytes */
#define VM_NO_EXPIRY 2 /* valid for ever: if it fails it could then be sent again later */

/* Reads `in`. Anything but VM_OK leaves no migration to sign. */
int vm_read(const uint8_t *in, size_t len, vm_migration_t *migration);

/* What `Migrate` names the new key by: SHA256(verifier || key), the key as
 * the account will hold it, with every leaf still to sign. */
void vm_key_hash(const uint8_t public_key[VM_PUBLIC_KEY_LEN], uint8_t hash[VM_DIGEST_LEN]);

/* The digest of the transaction that moves the account to the key
 * `public_key`, with a signature at `leaf`. */
void vm_digest(const vm_migration_t *migration, const uint8_t public_key[VM_PUBLIC_KEY_LEN],
               uint32_t leaf, uint8_t digest[VM_DIGEST_LEN]);

/* What an XMSS key signs for a Vector digest: SHA256("vector:" || digest). */
void vm_signed(const uint8_t digest[VM_DIGEST_LEN], uint8_t message[VM_DIGEST_LEN]);

#endif
