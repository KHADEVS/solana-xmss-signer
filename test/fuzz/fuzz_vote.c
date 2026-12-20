/*
 * libFuzzer harness: what the device reads from a host before it asks its
 * question. The readers of a vote and of a migration, the addresses and the
 * numbers written on the screen, the digests.
 *
 * Every buffer the code is handed is on the heap and of the exact size the
 * headers state, so that AddressSanitizer sees one byte too many. Beyond
 * memory, the code is held to what it promises:
 *
 *   - the verdict of a reader is the one its header describes, the fields
 *     are the bytes sent, and a vote that is refused leaves none;
 *   - an address on the screen reads back as the 32 bytes it stands for, in
 *     a decoder that shares no code with the encoder, and a number as
 *     printf writes it;
 *   - a digest has one answer, and another verdict, another leaf, another
 *     last slot, another key or another payer give another digest.
 *
 * Built and run by scripts/test_fuzz.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "squads_vote.h"
#include "vector_migrate.h"

static void fail(const char *what)
{
    fprintf(stderr, "PROPERTY FAILED: %s\n", what);
    abort();
}

static void *room(size_t len)
{
    void *p = malloc(len ? len : 1);

    if (!p) {
        abort();
    }
    return p;
}

static uint64_t be64(const uint8_t *in)
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < 8; i++) {
        v = (v << 8) | in[i];
    }
    return v;
}

/* An address as the device writes it, read back with long multiplication. */
static void address_reads_back(const uint8_t address[SV_ADDRESS_LEN])
{
    static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    char *out = room(SV_BASE58_LEN);
    uint8_t number[40];
    size_t len, i, zeros = 0, ones = 0;
    int j;

    memset(out, 0x7f, SV_BASE58_LEN);
    len = sv_base58(address, out);
    if (len >= SV_BASE58_LEN || out[len] != 0 || strlen(out) != len) {
        fail("base58: the length returned is not the length written");
    }
    if (len < 32 || len > 44) {
        fail("base58: an address is 32 to 44 characters");
    }
    memset(number, 0, sizeof(number));
    for (i = 0; i < len; i++) {
        const char *at = strchr(alphabet, out[i]);
        unsigned carry;

        if (!at) {
            fail("base58: a character outside the alphabet");
        }
        carry = (unsigned) (at - alphabet);
        for (j = 39; j >= 0; j--) {
            carry += 58u * number[j];
            number[j] = (uint8_t) carry;
            carry >>= 8;
        }
        if (carry) {
            fail("base58: more than 40 bytes");
        }
    }
    for (i = 0; i < 8; i++) {
        if (number[i]) {
            fail("base58: more than 32 bytes");
        }
    }
    if (memcmp(number + 8, address, SV_ADDRESS_LEN) != 0) {
        fail("base58: reads back as another address");
    }
    while (zeros < SV_ADDRESS_LEN && address[zeros] == 0) {
        zeros++;
    }
    while (ones < len && out[ones] == '1') {
        ones++;
    }
    if (zeros != ones) {
        fail("base58: as many 1s in front as zero bytes in front");
    }
    free(out);
}

static void number_reads_back(uint64_t v)
{
    char *out = room(SV_DECIMAL_LEN);
    char want[32];
    size_t len;

    memset(out, 0x7f, SV_DECIMAL_LEN);
    len = sv_decimal(v, out);
    snprintf(want, sizeof(want), "%llu", (unsigned long long) v);
    if (len >= SV_DECIMAL_LEN || out[len] != 0 || strcmp(out, want) != 0) {
        fail("decimal: not the number as printf writes it");
    }
    free(out);
}

static void vote(const uint8_t *in, size_t size, uint32_t leaf)
{
    static const sv_vote_t blank;
    sv_vote_t *v = room(sizeof(*v));
    uint8_t *first = room(SV_DIGEST_LEN), *second = room(SV_DIGEST_LEN);
    uint8_t *proposal = room(SV_ADDRESS_LEN);
    int got = sv_read(in, size, v), want;

    if (size != SV_WIRE_LEN || in[105] > 1) {
        want = SV_MALFORMED;
    } else {
        want = be64(in + 106) == SV_NEVER ? SV_NO_EXPIRY : SV_OK;
    }
    if (got != want) {
        fail("sv_read: the verdict");
    }
    if (got == SV_MALFORMED && memcmp(v, &blank, sizeof(blank)) != 0) {
        fail("sv_read: a malformed vote left fields");
    }
    if (got == SV_OK) {
        if (memcmp(v->member, in, 32) != 0 || memcmp(v->nonce, in + 32, 32) != 0 ||
            memcmp(v->multisig, in + 64, 32) != 0 || v->index != be64(in + 96) ||
            v->bump != in[104] || v->reject != in[105] || v->valid_until != be64(in + 106)) {
            fail("sv_read: a field is not the bytes sent");
        }
        address_reads_back(v->member);
        address_reads_back(v->multisig);
        sv_proposal(v, proposal);
        address_reads_back(proposal);
        number_reads_back(v->index);
        number_reads_back(v->valid_until);

        sv_digest(v, leaf, first);
        sv_digest(v, leaf, second);
        if (memcmp(first, second, SV_DIGEST_LEN) != 0) {
            fail("sv_digest: two answers for one vote");
        }
        v->reject ^= 1;
        sv_digest(v, leaf, second);
        if (memcmp(first, second, SV_DIGEST_LEN) == 0) {
            fail("sv_digest: an approval and a rejection share a digest");
        }
        v->reject ^= 1;
        sv_digest(v, leaf + 1, second);
        if (memcmp(first, second, SV_DIGEST_LEN) == 0) {
            fail("sv_digest: two leaves share a digest");
        }
        v->valid_until ^= 1;
        sv_digest(v, leaf, second);
        if (memcmp(first, second, SV_DIGEST_LEN) == 0) {
            fail("sv_digest: two last slots share a digest");
        }
        sv_signed(first, second);
    }
    free(v);
    free(first);
    free(second);
    free(proposal);
}

static void migration(const uint8_t *in, size_t size, uint32_t leaf)
{
    vm_migration_t *m = room(sizeof(*m));
    uint8_t *first = room(VM_DIGEST_LEN), *second = room(VM_DIGEST_LEN);
    uint8_t *key = room(VM_PUBLIC_KEY_LEN);
    int got = vm_read(in, size, m), want;

    if (size != VM_WIRE_LEN) {
        want = VM_MALFORMED;
    } else {
        want = be64(in + 96) == UINT64_MAX ? VM_NO_EXPIRY : VM_OK;
    }
    if (got != want) {
        fail("vm_read: the verdict");
    }
    if (got == VM_OK) {
        if (memcmp(m->account, in, 32) != 0 || memcmp(m->nonce, in + 32, 32) != 0 ||
            memcmp(m->payer, in + 64, 32) != 0 || m->valid_until != be64(in + 96)) {
            fail("vm_read: a field is not the bytes sent");
        }
        address_reads_back(m->account);
        address_reads_back(m->payer);

        /* Any 41 bytes stand for the key the account moves to. */
        memcpy(key, in + 20, VM_PUBLIC_KEY_LEN);
        vm_digest(m, key, leaf, first);
        vm_digest(m, key, leaf, second);
        if (memcmp(first, second, VM_DIGEST_LEN) != 0) {
            fail("vm_digest: two answers for one migration");
        }
        key[VM_PUBLIC_KEY_LEN - 1] ^= 1;
        vm_digest(m, key, leaf, second);
        if (memcmp(first, second, VM_DIGEST_LEN) == 0) {
            fail("vm_digest: two keys share a digest");
        }
        m->payer[0] ^= 1;
        vm_digest(m, key, leaf, first);
        if (memcmp(first, second, VM_DIGEST_LEN) == 0) {
            fail("vm_digest: two payers share a digest");
        }
        vm_signed(first, second);
    }
    free(m);
    free(first);
    free(second);
    free(key);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t *in = room(size);
    uint32_t leaf = 0;

    if (size) {
        memcpy(in, data, size);
    }
    if (size >= 4) {
        leaf = (((uint32_t) in[0] << 24) | ((uint32_t) in[1] << 16) | ((uint32_t) in[2] << 8) |
                (uint32_t) in[3]) % 300;
    }
    /* An address or a number alone. */
    if (size == SV_ADDRESS_LEN) {
        address_reads_back(in);
    }
    if (size == 8) {
        number_reads_back(be64(in));
    }
    vote(in, size, leaf);
    migration(in, size, leaf);
    free(in);
    return 0;
}
