/* What every transaction the device reads has in common: see vector_parts.h. */
#include "vector_parts.h"

/* vector6ET6FCE7SuVSX4sySruk7LmVKbgrHKfGZMeny */
const uint8_t VX_VECTOR[VX_ADDRESS_LEN] = {
    0x0d, 0xbe, 0x51, 0x92, 0xfb, 0xa9, 0xe4, 0x47, 0xd5, 0x77, 0xd5, 0x57, 0x51, 0x3c, 0x49, 0xce,
    0xb8, 0xa1, 0x56, 0x09, 0xde, 0xa3, 0x44, 0xe2, 0xb3, 0x5e, 0xa8, 0xb5, 0x67, 0x12, 0xc2, 0x9e};

/* xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt */
const uint8_t VX_XMSS_VERIFIER[VX_ADDRESS_LEN] = {
    0x0e, 0x49, 0xaf, 0xe6, 0x93, 0xd9, 0x22, 0xdb, 0x8d, 0x06, 0x26, 0xee, 0xb9, 0xec, 0x0c, 0xa5,
    0xed, 0x51, 0x63, 0x7f, 0xbe, 0x40, 0xb8, 0xd9, 0x07, 0x2f, 0xfb, 0x02, 0x64, 0x97, 0x22, 0x8f};

/* Sysvar1nstructions1111111111111111111111111 */
static const uint8_t INSTRUCTIONS[VX_ADDRESS_LEN] = {
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x66, 0x35, 0xda, 0xd4, 0x04, 0x55, 0xfd, 0xc2, 0xc0,
    0xc1, 0x24, 0xc6, 0x8f, 0x21, 0x56, 0x75, 0xa5, 0xdb, 0xba, 0xcb, 0x5f, 0x08, 0x00, 0x00, 0x00};

/* Vector's instructions, by their first byte. */
#define VECTOR_ADVANCE 0
#define VECTOR_PASSTHROUGH 1

/* The data of each instruction. */
#define VERIFY_HEAD 9 /* one update, of the whole state: the next leaf */
#define VERIFY_DATA (VERIFY_HEAD + VX_SIGNATURE_LEN)
#define ADVANCE_DATA 9 /* its number, the last slot */
/* The Passthrough's, before the data of the instruction it runs: its number,
 * 1 signer, as its vector account, 1 instruction; that instruction's number
 * of accounts, how many of them sign, which ones, the length of its data. */
#define PASSTHROUGH_HEAD(signing) (4 + 2 + (signing) + 2)

/* The Passthrough's accounts before those of the instruction it runs: the
 * sysvar, the vector account, the program that is run. */
#define PASSTHROUGH_OWN 3

#define INSTRUCTION_LEN(accounts, data) (2 + 33 * (accounts) + 32 + 2 + (data))

/* The accounts that sign the instruction the Passthrough runs: the vector
 * account, and whoever pays if the instruction has it sign. */
static uint8_t signing(const vx_shape_t *shape)
{
    return shape->payer ? 2 : 1;
}

void vx_put8(xh_ctx *h, uint8_t v)
{
    xh_update(h, &v, 1);
}

void vx_put16(xh_ctx *h, uint16_t v)
{
    uint8_t b[2] = {(uint8_t) v, (uint8_t) (v >> 8)};
    xh_update(h, b, sizeof(b));
}

void vx_put64(xh_ctx *h, uint64_t v)
{
    uint8_t b[8];
    for (uint8_t i = 0; i < 8; i++) {
        b[i] = (uint8_t) (v >> (8 * i));
    }
    xh_update(h, b, sizeof(b));
}

void vx_put_account(xh_ctx *h, uint8_t flags, const uint8_t address[VX_ADDRESS_LEN])
{
    vx_put8(h, flags);
    xh_update(h, address, VX_ADDRESS_LEN);
}

void vx_begin(xh_ctx *h, const vx_shape_t *shape, const uint8_t account[VX_ADDRESS_LEN],
              uint32_t leaf, uint64_t valid_until)
{
    uint32_t next = leaf + 1;
    uint16_t count = (uint16_t) (3 + shape->after);
    uint16_t accounts = (uint16_t) (PASSTHROUGH_OWN + shape->accounts);
    uint16_t head = (uint16_t) PASSTHROUGH_HEAD(signing(shape));
    /* Where each instruction starts, after the count and these very numbers. */
    uint16_t at = (uint16_t) (2 + 2 * count);

    xh_init(h, XMSS_HASH_SHA256);
    vx_put16(h, count);
    vx_put16(h, at);
    at = (uint16_t) (at + INSTRUCTION_LEN(2, VERIFY_DATA));
    vx_put16(h, at);
    at = (uint16_t) (at + INSTRUCTION_LEN(2, ADVANCE_DATA));
    vx_put16(h, at);
    if (shape->after) {
        at = (uint16_t) (at + INSTRUCTION_LEN(accounts, head + shape->data));
        vx_put16(h, at);
    }

    /* Verify. Its second account is the digest, with no flag: the address
     * is not hashed, and neither is the signature after the update. */
    vx_put16(h, 2);
    vx_put_account(h, VX_WRITABLE, account);
    vx_put8(h, VX_READ_ONLY);
    xh_update(h, VX_XMSS_VERIFIER, VX_ADDRESS_LEN);
    vx_put16(h, VERIFY_DATA);
    vx_put8(h, 1);  /* one update */
    vx_put16(h, 0); /* from the start of the state */
    vx_put16(h, 4); /* of 4 bytes: the lowest leaf that may sign from now on */
    vx_put16(h, (uint16_t) next);
    vx_put16(h, (uint16_t) (next >> 16));

    /* Advance, which writes the account. */
    vx_put16(h, 2);
    vx_put_account(h, VX_WRITABLE, account);
    vx_put_account(h, VX_READ_ONLY, INSTRUCTIONS);
    xh_update(h, VX_VECTOR, VX_ADDRESS_LEN);
    vx_put16(h, ADVANCE_DATA);
    vx_put8(h, VECTOR_ADVANCE);
    vx_put64(h, valid_until);

    /* Passthrough: the sysvar, who acts, then the program and the accounts
     * of the one instruction it runs. */
    vx_put16(h, accounts);
    vx_put_account(h, VX_READ_ONLY, INSTRUCTIONS);
    vx_put_account(h, VX_WRITABLE, account);
}

void vx_run(xh_ctx *h, const vx_shape_t *shape)
{
    xh_update(h, VX_VECTOR, VX_ADDRESS_LEN);
    vx_put16(h, (uint16_t) (PASSTHROUGH_HEAD(signing(shape)) + shape->data));
    vx_put8(h, VECTOR_PASSTHROUGH);
    vx_put8(h, 1); /* one signer */
    vx_put8(h, 0); /* as its vector account, not its system address */
    vx_put8(h, 1); /* one instruction */
    vx_put8(h, shape->accounts);
    /* Those of them that sign, in order: the vector account, by Vector's
     * hand, and whoever pays, by its own on the transaction. */
    vx_put8(h, signing(shape));
    vx_put8(h, shape->signer);
    if (shape->payer) {
        vx_put8(h, shape->payer);
    }
    vx_put16(h, shape->data);
}

void vx_end(xh_ctx *h, const uint8_t nonce[VX_DIGEST_LEN], uint8_t digest[VX_DIGEST_LEN])
{
    uint8_t transaction[VX_DIGEST_LEN];

    /* The instruction that runs when the digest is checked: the Advance. */
    vx_put16(h, 1);
    xh_final(h, transaction);

    xh_init(h, XMSS_HASH_SHA256);
    xh_update(h, transaction, sizeof(transaction));
    xh_update(h, nonce, VX_DIGEST_LEN);
    xh_final(h, digest);
}

void vx_signed(const uint8_t digest[VX_DIGEST_LEN], uint8_t message[VX_DIGEST_LEN])
{
    static const char PREFIX[] = "vector:";
    xh_ctx h;

    xh_init(&h, XMSS_HASH_SHA256);
    xh_update(&h, (const uint8_t *) PREFIX, sizeof(PREFIX) - 1);
    xh_update(&h, digest, VX_DIGEST_LEN);
    xh_final(&h, message);
}
