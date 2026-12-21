/* A Vector account that moves to another XMSS key: see vector_migrate.h. */
#include "vector_migrate.h"

#include <string.h>

#include "vector_parts.h"

/* Vector's instructions, by their first byte. */
#define VECTOR_INITIALIZE 2
#define VECTOR_MIGRATE 7
/* The length of an XMSS account's state: the lowest leaf that may sign. */
#define XMSS_STATE_LEN 4
/* Migrate's data: its number, the state's length, the hash of the key. */
#define MIGRATE_DATA (1 + 2 + VM_DIGEST_LEN)
/* Initialize's: its number, the state's length, the state, the key. */
#define INITIALIZE_DATA (1 + 2 + XMSS_STATE_LEN + VM_PUBLIC_KEY_LEN)

/* The lengths this file states are those the shared parts are built on. */
typedef char vm_same_signature[VM_SIGNATURE_LEN == VX_SIGNATURE_LEN ? 1 : -1];
typedef char vm_same_digest[VM_DIGEST_LEN == VX_DIGEST_LEN ? 1 : -1];

/* A new key's state: its leaf 0 is the lowest that may sign. */
static const uint8_t FIRST_LEAF[XMSS_STATE_LEN] = {0};
/* 11111111111111111111111111111111, the system program */
static const uint8_t SYSTEM[VM_ADDRESS_LEN] = {0};

static uint64_t be64(const uint8_t *in)
{
    uint64_t v = 0;
    for (uint8_t i = 0; i < 8; i++) {
        v = (v << 8) | in[i];
    }
    return v;
}

int vm_read(const uint8_t *in, size_t len, vm_migration_t *migration)
{
    memset(migration, 0, sizeof(*migration));
    if (len != VM_WIRE_LEN) {
        return VM_MALFORMED;
    }
    memcpy(migration->account, in, 32);
    memcpy(migration->nonce, in + 32, 32);
    memcpy(migration->payer, in + 64, 32);
    migration->valid_until = be64(in + 96);
    if (migration->valid_until == UINT64_MAX) {
        return VM_NO_EXPIRY;
    }
    return VM_OK;
}

void vm_key_hash(const uint8_t public_key[VM_PUBLIC_KEY_LEN], uint8_t hash[VM_DIGEST_LEN])
{
    xh_ctx h;

    /* The key as vector-xmss writes it in an account: its state, then the
     * public key. */
    xh_init(&h, XMSS_HASH_SHA256);
    xh_update(&h, VX_XMSS_VERIFIER, VX_ADDRESS_LEN);
    xh_update(&h, FIRST_LEAF, sizeof(FIRST_LEAF));
    xh_update(&h, public_key, VM_PUBLIC_KEY_LEN);
    xh_final(&h, hash);
}

void vm_digest(const vm_migration_t *migration, const uint8_t public_key[VM_PUBLIC_KEY_LEN],
               uint32_t leaf, uint8_t digest[VM_DIGEST_LEN])
{
    /* Migrate has four accounts, the account first and who pays third, and
     * both sign it. Initialize follows. */
    static const vx_shape_t SHAPE = {4, 0, MIGRATE_DATA, 1, 2};
    xh_ctx h;
    uint8_t key_hash[VM_DIGEST_LEN];

    vm_key_hash(public_key, key_hash);
    vx_begin(&h, &SHAPE, migration->account, leaf, migration->valid_until);
    /* The Migrate: Vector, then the account, which signs, the verifier of
     * the new key, who pays, and the system program. */
    vx_put_account(&h, VX_READ_ONLY, VX_VECTOR);
    vx_put_account(&h, VX_WRITABLE, migration->account);
    vx_put_account(&h, VX_READ_ONLY, VX_XMSS_VERIFIER);
    vx_put_account(&h, VX_PAYER, migration->payer);
    vx_put_account(&h, VX_READ_ONLY, SYSTEM);
    vx_run(&h, &SHAPE);
    vx_put8(&h, VECTOR_MIGRATE);
    vx_put16(&h, XMSS_STATE_LEN);
    xh_update(&h, key_hash, sizeof(key_hash));

    /* The Initialize, which gives the account the key the hash names. */
    vx_put16(&h, 4);
    vx_put_account(&h, VX_PAYER, migration->payer);
    vx_put_account(&h, VX_WRITABLE, migration->account);
    vx_put_account(&h, VX_READ_ONLY, SYSTEM);
    vx_put_account(&h, VX_READ_ONLY, VX_XMSS_VERIFIER);
    xh_update(&h, VX_VECTOR, VX_ADDRESS_LEN);
    vx_put16(&h, INITIALIZE_DATA);
    vx_put8(&h, VECTOR_INITIALIZE);
    vx_put16(&h, XMSS_STATE_LEN);
    xh_update(&h, FIRST_LEAF, sizeof(FIRST_LEAF));
    xh_update(&h, public_key, VM_PUBLIC_KEY_LEN);
    vx_end(&h, migration->nonce, digest);
}

void vm_signed(const uint8_t digest[VM_DIGEST_LEN], uint8_t message[VM_DIGEST_LEN])
{
    vx_signed(digest, message);
}
