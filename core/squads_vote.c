/* A Squads v4 vote cast by a Vector account: see squads_vote.h. */
#include "squads_vote.h"

#include <string.h>

#include "vector_parts.h"

/* SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf, Squads v4 */
static const uint8_t SQUADS[SV_ADDRESS_LEN] = {
    0x06, 0x81, 0xc4, 0xce, 0x47, 0xe2, 0x23, 0x68, 0xb8, 0xb1, 0x55, 0x5e, 0xc8, 0x87, 0xaf, 0x09,
    0x2e, 0xfc, 0x7e, 0xfb, 0xb6, 0x6c, 0xa3, 0xf5, 0x2f, 0xbf, 0x68, 0xd4, 0xac, 0x9c, 0xb7, 0xa8};

/* Anchor's selectors: the first 8 bytes of SHA256("global:<name>"). */
static const uint8_t PROPOSAL_APPROVE[8] = {0x90, 0x25, 0xa4, 0x88, 0xbc, 0xd8, 0x2a, 0xf8};
static const uint8_t PROPOSAL_REJECT[8] = {0xf3, 0x3e, 0x86, 0x9c, 0xe6, 0x6a, 0xf6, 0x87};

/* The vote's data: the selector, no memo. */
#define VOTE_DATA 9

/* The lengths squads_vote.h states are those the shared parts are built on. */
typedef char sv_same_signature[SV_SIGNATURE_LEN == VX_SIGNATURE_LEN ? 1 : -1];
typedef char sv_same_digest[SV_DIGEST_LEN == VX_DIGEST_LEN ? 1 : -1];

static uint64_t be64(const uint8_t *in)
{
    uint64_t v = 0;
    for (uint8_t i = 0; i < 8; i++) {
        v = (v << 8) | in[i];
    }
    return v;
}

int sv_read(const uint8_t *in, size_t len, sv_vote_t *vote)
{
    memset(vote, 0, sizeof(*vote));
    if (len != SV_WIRE_LEN || in[105] > 1) {
        return SV_MALFORMED;
    }
    memcpy(vote->member, in, 32);
    memcpy(vote->nonce, in + 32, 32);
    memcpy(vote->multisig, in + 64, 32);
    vote->index = be64(in + 96);
    vote->bump = in[104];
    vote->reject = in[105];
    vote->valid_until = be64(in + 106);
    if (vote->valid_until == SV_NEVER) {
        return SV_NO_EXPIRY;
    }
    return SV_OK;
}

void sv_proposal(const sv_vote_t *vote, uint8_t proposal[SV_ADDRESS_LEN])
{
    /* Squads: ["multisig", multisig, "transaction", index, "proposal"], and
     * a program address is the hash of its seeds, its bump, the program and
     * a marker. */
    static const char PREFIX[] = "multisig";
    static const char TRANSACTION[] = "transaction";
    static const char PROPOSAL[] = "proposal";
    static const char MARKER[] = "ProgramDerivedAddress";
    xh_ctx h;

    xh_init(&h, XMSS_HASH_SHA256);
    xh_update(&h, (const uint8_t *) PREFIX, sizeof(PREFIX) - 1);
    xh_update(&h, vote->multisig, SV_ADDRESS_LEN);
    xh_update(&h, (const uint8_t *) TRANSACTION, sizeof(TRANSACTION) - 1);
    vx_put64(&h, vote->index);
    xh_update(&h, (const uint8_t *) PROPOSAL, sizeof(PROPOSAL) - 1);
    vx_put8(&h, vote->bump);
    xh_update(&h, SQUADS, SV_ADDRESS_LEN);
    xh_update(&h, (const uint8_t *) MARKER, sizeof(MARKER) - 1);
    xh_final(&h, proposal);
}

void sv_digest(const sv_vote_t *vote, uint32_t leaf, uint8_t digest[SV_DIGEST_LEN])
{
    /* Squads' vote has three accounts, the member second, and nothing
     * follows it. */
    static const vx_shape_t SHAPE = {3, 1, VOTE_DATA, 0, 0};
    xh_ctx h;
    uint8_t proposal[SV_ADDRESS_LEN];

    sv_proposal(vote, proposal);
    vx_begin(&h, &SHAPE, vote->member, leaf, vote->valid_until);
    /* The vote: Squads, then the multisig, the member, who signs and whose
     * account the Advance writes, and the proposal, which Squads writes. */
    vx_put_account(&h, VX_READ_ONLY, SQUADS);
    vx_put_account(&h, VX_READ_ONLY, vote->multisig);
    vx_put_account(&h, VX_WRITABLE, vote->member);
    vx_put_account(&h, VX_WRITABLE, proposal);
    vx_run(&h, &SHAPE);
    xh_update(&h, vote->reject ? PROPOSAL_REJECT : PROPOSAL_APPROVE, 8);
    vx_put8(&h, 0); /* no memo */
    vx_end(&h, vote->nonce, digest);
}

void sv_signed(const uint8_t digest[SV_DIGEST_LEN], uint8_t message[SV_DIGEST_LEN])
{
    vx_signed(digest, message);
}

size_t sv_base58(const uint8_t in[SV_ADDRESS_LEN], char *out)
{
    static const char ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    uint8_t digits[SV_BASE58_LEN - 1]; /* base 58, the lowest first */
    size_t count = 0;
    size_t zeros = 0;
    size_t len = 0;
    size_t i, j;

    while (zeros < SV_ADDRESS_LEN && in[zeros] == 0) {
        zeros++;
    }
    for (i = zeros; i < SV_ADDRESS_LEN; i++) {
        uint32_t carry = in[i];
        for (j = 0; j < count; j++) {
            carry += (uint32_t) digits[j] << 8;
            digits[j] = (uint8_t) (carry % 58);
            carry /= 58;
        }
        /* 32 bytes never take more digits than there is room for. */
        while (carry > 0 && count < sizeof(digits)) {
            digits[count++] = (uint8_t) (carry % 58);
            carry /= 58;
        }
    }
    /* A zero byte in front is written as a 1. */
    for (i = 0; i < zeros; i++) {
        out[len++] = '1';
    }
    for (i = count; i > 0; i--) {
        out[len++] = ALPHABET[digits[i - 1]];
    }
    out[len] = 0;
    return len;
}

size_t sv_decimal(uint64_t value, char *out)
{
    char digits[SV_DECIMAL_LEN - 1];
    size_t count = 0;
    size_t len = 0;

    do {
        digits[count++] = (char) ('0' + (char) (value % 10));
        value /= 10;
    } while (value > 0);
    while (count > 0) {
        out[len++] = digits[--count];
    }
    out[len] = 0;
    return len;
}
