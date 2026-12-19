/* A Squads v4 vote cast by a Vector account: see squads_vote.h. */
#include "squads_vote.h"

#include <string.h>

#include "xmss_hash.h"

/* vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV */
static const uint8_t VECTOR[SV_ADDRESS_LEN] = {
    0x0d, 0xbe, 0x51, 0x92, 0xfc, 0x88, 0x97, 0x35, 0x6e, 0x93, 0xce, 0x42, 0x4c, 0x2e, 0x60, 0xbf,
    0xd1, 0x24, 0x57, 0xb9, 0xbc, 0x8d, 0x49, 0x1a, 0x8d, 0xb6, 0x9c, 0x6a, 0x1a, 0x43, 0x27, 0x48};

/* xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt, the verifier of vector-xmss */
static const uint8_t VERIFIER[SV_ADDRESS_LEN] = {
    0x0e, 0x49, 0xaf, 0xe6, 0x93, 0xd9, 0x22, 0xdb, 0x8d, 0x06, 0x26, 0xee, 0xb9, 0xec, 0x0c, 0xa5,
    0xed, 0x51, 0x63, 0x7f, 0xbe, 0x40, 0xb8, 0xd9, 0x07, 0x2f, 0xfb, 0x02, 0x64, 0x97, 0x22, 0x8f};

/* SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf, Squads v4 */
static const uint8_t SQUADS[SV_ADDRESS_LEN] = {
    0x06, 0x81, 0xc4, 0xce, 0x47, 0xe2, 0x23, 0x68, 0xb8, 0xb1, 0x55, 0x5e, 0xc8, 0x87, 0xaf, 0x09,
    0x2e, 0xfc, 0x7e, 0xfb, 0xb6, 0x6c, 0xa3, 0xf5, 0x2f, 0xbf, 0x68, 0xd4, 0xac, 0x9c, 0xb7, 0xa8};

/* Sysvar1nstructions1111111111111111111111111 */
static const uint8_t INSTRUCTIONS[SV_ADDRESS_LEN] = {
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x66, 0x35, 0xda, 0xd4, 0x04, 0x55, 0xfd, 0xc2, 0xc0,
    0xc1, 0x24, 0xc6, 0x8f, 0x21, 0x56, 0x75, 0xa5, 0xdb, 0xba, 0xcb, 0x5f, 0x08, 0x00, 0x00, 0x00};

/* Anchor's selectors: the first 8 bytes of SHA256("global:<name>"). */
static const uint8_t PROPOSAL_APPROVE[8] = {0x90, 0x25, 0xa4, 0x88, 0xbc, 0xd8, 0x2a, 0xf8};
static const uint8_t PROPOSAL_REJECT[8] = {0xf3, 0x3e, 0x86, 0x9c, 0xe6, 0x6a, 0xf6, 0x87};

/* Vector's instructions, by their first byte. */
#define VECTOR_ADVANCE 0
#define VECTOR_PASSTHROUGH 1

/* An account's flags in the instructions sysvar, as the whole transaction
 * has them. Vector's `Advance` writes the member's account; the proposal is
 * written by Squads. Nothing else is, and nothing signs: Vector gives the
 * member its signature when it calls Squads. Whoever pays for the
 * transaction is in none of its instructions. */
#define READ_ONLY 0
#define WRITABLE 2

/* The data of each instruction. */
#define VERIFY_HEAD 9 /* one update, of the whole state: the next leaf */
#define VERIFY_DATA (VERIFY_HEAD + SV_SIGNATURE_LEN)
#define ADVANCE_DATA 9 /* its number, the last slot */
#define VOTE_DATA 9    /* the selector, no memo */
/* its number, 1 signer, as its vector account, 1 instruction:
 * 3 accounts, 1 of them signs, the second, the data's length, the data */
#define PASSTHROUGH_DATA (4 + 3 + 2 + VOTE_DATA)

/* The sysvar: the number of instructions and where each starts, the
 * instructions, the index of the running one. An instruction: the number of
 * its accounts, the flags and address of each, the program, the length of
 * the data, the data. Every number 16 bits, little-endian. */
#define INSTRUCTION_LEN(accounts, data) (2 + 33 * (accounts) + 32 + 2 + (data))
#define VERIFY_AT (2 + 2 * 3)
#define ADVANCE_AT (VERIFY_AT + INSTRUCTION_LEN(2, VERIFY_DATA))
#define PASSTHROUGH_AT (ADVANCE_AT + INSTRUCTION_LEN(2, ADVANCE_DATA))

static void put8(xh_ctx *h, uint8_t v)
{
    xh_update(h, &v, 1);
}

static void put16(xh_ctx *h, uint16_t v)
{
    uint8_t b[2] = {(uint8_t) v, (uint8_t) (v >> 8)};
    xh_update(h, b, sizeof(b));
}

static void le64(uint64_t v, uint8_t out[8])
{
    for (uint8_t i = 0; i < 8; i++) {
        out[i] = (uint8_t) (v >> (8 * i));
    }
}

static void put_account(xh_ctx *h, uint8_t flags, const uint8_t address[SV_ADDRESS_LEN])
{
    put8(h, flags);
    xh_update(h, address, SV_ADDRESS_LEN);
}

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
    uint8_t index[8];

    le64(vote->index, index);
    xh_init(&h, XMSS_HASH_SHA256);
    xh_update(&h, (const uint8_t *) PREFIX, sizeof(PREFIX) - 1);
    xh_update(&h, vote->multisig, SV_ADDRESS_LEN);
    xh_update(&h, (const uint8_t *) TRANSACTION, sizeof(TRANSACTION) - 1);
    xh_update(&h, index, sizeof(index));
    xh_update(&h, (const uint8_t *) PROPOSAL, sizeof(PROPOSAL) - 1);
    put8(&h, vote->bump);
    xh_update(&h, SQUADS, SV_ADDRESS_LEN);
    xh_update(&h, (const uint8_t *) MARKER, sizeof(MARKER) - 1);
    xh_final(&h, proposal);
}

void sv_digest(const sv_vote_t *vote, uint32_t leaf, uint8_t digest[SV_DIGEST_LEN])
{
    xh_ctx h;
    uint8_t proposal[SV_ADDRESS_LEN];
    uint8_t transaction[SV_DIGEST_LEN];
    uint8_t number[8];

    sv_proposal(vote, proposal);
    xh_init(&h, XMSS_HASH_SHA256);

    put16(&h, 3);
    put16(&h, VERIFY_AT);
    put16(&h, ADVANCE_AT);
    put16(&h, PASSTHROUGH_AT);

    /* Verify. Its second account is the digest, with no flag: the address
     * is not hashed, and neither is the signature after the update. */
    put16(&h, 2);
    put_account(&h, WRITABLE, vote->member);
    put8(&h, READ_ONLY);
    xh_update(&h, VERIFIER, SV_ADDRESS_LEN);
    put16(&h, VERIFY_DATA);
    put8(&h, 1);  /* one update */
    put16(&h, 0); /* from the start of the state */
    put16(&h, 4); /* of 4 bytes: the lowest leaf that may sign from now on */
    le64((uint64_t) leaf + 1, number);
    xh_update(&h, number, 4);

    /* Advance. */
    put16(&h, 2);
    put_account(&h, WRITABLE, vote->member);
    put_account(&h, READ_ONLY, INSTRUCTIONS);
    xh_update(&h, VECTOR, SV_ADDRESS_LEN);
    put16(&h, ADVANCE_DATA);
    put8(&h, VECTOR_ADVANCE);
    le64(vote->valid_until, number);
    xh_update(&h, number, sizeof(number));

    /* Passthrough: the sysvar, who acts, then the program and the accounts
     * of the one instruction it runs. */
    put16(&h, 6);
    put_account(&h, READ_ONLY, INSTRUCTIONS);
    put_account(&h, WRITABLE, vote->member);
    put_account(&h, READ_ONLY, SQUADS);
    put_account(&h, READ_ONLY, vote->multisig);
    put_account(&h, WRITABLE, vote->member);
    put_account(&h, WRITABLE, proposal);
    xh_update(&h, VECTOR, SV_ADDRESS_LEN);
    put16(&h, PASSTHROUGH_DATA);
    put8(&h, VECTOR_PASSTHROUGH);
    put8(&h, 1); /* one signer */
    put8(&h, 0); /* as its vector account, not its system address */
    put8(&h, 1); /* one instruction */
    put8(&h, 3); /* of three accounts */
    put8(&h, 1); /* one of them signs */
    put8(&h, 1); /* the second: the member */
    put16(&h, VOTE_DATA);
    xh_update(&h, vote->reject ? PROPOSAL_REJECT : PROPOSAL_APPROVE, 8);
    put8(&h, 0); /* no memo */

    /* The instruction that runs when the digest is checked: the Advance. */
    put16(&h, 1);
    xh_final(&h, transaction);

    xh_init(&h, XMSS_HASH_SHA256);
    xh_update(&h, transaction, sizeof(transaction));
    xh_update(&h, vote->nonce, SV_DIGEST_LEN);
    xh_final(&h, digest);
}

void sv_signed(const uint8_t digest[SV_DIGEST_LEN], uint8_t message[SV_DIGEST_LEN])
{
    static const char PREFIX[] = "vector:";
    xh_ctx h;

    xh_init(&h, XMSS_HASH_SHA256);
    xh_update(&h, (const uint8_t *) PREFIX, sizeof(PREFIX) - 1);
    xh_update(&h, digest, SV_DIGEST_LEN);
    xh_final(&h, message);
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
