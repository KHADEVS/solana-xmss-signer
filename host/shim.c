/*
 * The portable core behind a few plain calls, for the Rust library. A scheme
 * is named by the number the device gives it, so that no structure of the
 * core has to be written a second time in Rust.
 */
#include <string.h>

#include "squads_vote.h"
#include "vector_migrate.h"
#include "xmss_core.h"
#include "xmss_host.h"
#include "xmss_profiles.h"

#define XSH_MSG_LEN 32

static const xmss_params_t *scheme(uint8_t id)
{
    switch (id) {
        case 0:
            return &XMSS_BLUESHIFT_03;
        case 1:
            return &XMSS_BLUESHIFT_04;
        case 2:
            return &XMSS_ANZA_DRAFT;
        default:
            return NULL;
    }
}

/* out: n, the length of P, of a salt, of a signature, of a public key, the
 * number of leaves, the search bound K. Returns 0 for a scheme the core does
 * not have. */
int xsh_sizes(uint8_t id, uint32_t out[7])
{
    const xmss_params_t *p = scheme(id);

    if (p == NULL || !xmss_params_ok(p)) {
        return 0;
    }
    out[0] = p->n;
    out[1] = p->param_len;
    out[2] = p->salt_len;
    out[3] = (uint32_t) xmss_sig_len(p);
    out[4] = (uint32_t) xmss_pk_len(p);
    out[5] = (uint32_t) 1 << p->height;
    out[6] = p->max_trials;
    return 1;
}

/* The first counter c below the bound for which r0 + c is an accepted salt
 * for the 32-byte `msg` at `leaf`. Returns 0 if there is none. */
int xsh_search(uint8_t id, const uint8_t *param, uint32_t leaf, const uint8_t *msg,
               const uint8_t *r0, uint32_t *c)
{
    const xmss_params_t *p = scheme(id);

    return p != NULL && xmss_search(p, param, leaf, msg, XSH_MSG_LEN, r0, c);
}

/* Whether `sig` is a signature of the 32-byte `msg` under the public key
 * `pk` (root, then P), and at which leaf. */
int xsh_verify(uint8_t id, const uint8_t *pk, const uint8_t *msg, const uint8_t *sig,
               size_t sig_len, uint32_t *leaf)
{
    const xmss_params_t *p = scheme(id);

    return p != NULL && xmss_verify(p, pk, pk + p->n, msg, XSH_MSG_LEN, sig, sig_len, leaf);
}

/* A Squads vote as a host sends it (SV_WIRE_LEN bytes), read as the device
 * reads it: the proposal's address, the digest of the vote's transaction
 * with a signature at `leaf`, and what the key signs for it. Returns SV_OK,
 * or why the device refuses to read it. */
int xsh_vote(const uint8_t *wire, size_t len, uint32_t leaf, uint8_t *proposal, uint8_t *digest,
             uint8_t *message)
{
    sv_vote_t vote;
    int result = sv_read(wire, len, &vote);

    if (result != SV_OK) {
        return result;
    }
    sv_proposal(&vote, proposal);
    sv_digest(&vote, leaf, digest);
    sv_signed(digest, message);
    return SV_OK;
}

/* A migration as a host sends it (VM_WIRE_LEN bytes) to the key `new_key`,
 * read as the device reads it: the hash that names the new key, the digest
 * of the transaction with a signature at `leaf`, and what the key signs for
 * it. Returns VM_OK, or why the device refuses to read it. */
int xsh_migration(const uint8_t *wire, size_t len, const uint8_t *new_key, uint32_t leaf,
                  uint8_t *key_hash, uint8_t *digest, uint8_t *message)
{
    vm_migration_t migration;
    int result = vm_read(wire, len, &migration);

    if (result != VM_OK) {
        return result;
    }
    vm_key_hash(new_key, key_hash);
    vm_digest(&migration, new_key, leaf, digest);
    vm_signed(digest, message);
    return VM_OK;
}

/* What an XMSS key signs for a Vector digest: SHA256("vector:" || digest). */
void xsh_vector_signed(const uint8_t *digest, uint8_t *message)
{
    sv_signed(digest, message);
}

/* An address as Solana writes one. `out` takes SV_BASE58_LEN bytes; returns
 * the number of characters. */
size_t xsh_base58(const uint8_t *in, char *out)
{
    return sv_base58(in, out);
}
