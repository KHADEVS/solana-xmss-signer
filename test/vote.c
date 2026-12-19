/*
 * The device's reading of a Squads vote, against Vector's SDK.
 *
 *   vote <cases file>
 *
 * Each case is a vote and what Vector's SDK and Squads' addresses give for
 * it (demo/squads/src/vectors.rs wrote them). From the fields a host sends,
 * core/squads_vote.c must find the same proposal, the same digest and the
 * same message to sign, and write the multisig and the numbers as Solana
 * does.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "squads_vote.h"

static unsigned checks, failures;

static void check(int ok, unsigned line, const char *what)
{
    checks++;
    if (!ok) {
        failures++;
        printf("FAIL line %u: %s\n", line, what);
    }
}

static int unhex(const char *text, uint8_t *out, size_t len)
{
    if (strlen(text) != 2 * len) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned byte;
        if (sscanf(text + 2 * i, "%2x", &byte) != 1) {
            return 0;
        }
        out[i] = (uint8_t) byte;
    }
    return 1;
}

static void be64(uint64_t v, uint8_t *out)
{
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t) (v >> (8 * (7 - i)));
    }
}

/* The vote as a host sends it. */
static void wire_of(const sv_vote_t *vote, uint8_t wire[SV_WIRE_LEN])
{
    memcpy(wire, vote->member, 32);
    memcpy(wire + 32, vote->nonce, 32);
    memcpy(wire + 64, vote->multisig, 32);
    be64(vote->index, wire + 96);
    wire[104] = vote->bump;
    wire[105] = vote->reject;
    be64(vote->valid_until, wire + 106);
}

static void vote_case(unsigned line, char *words[], int count)
{
    sv_vote_t want, vote;
    uint8_t wire[SV_WIRE_LEN];
    uint8_t proposal[32], digest[32], message[32];
    uint8_t got[32];
    char text[SV_BASE58_LEN];
    char number[SV_DECIMAL_LEN];
    uint32_t leaf;

    memset(&want, 0, sizeof(want));
    if (count != 13 || !unhex(words[1], want.member, 32) || !unhex(words[2], want.nonce, 32) ||
        !unhex(words[3], want.multisig, 32) || !unhex(words[9], proposal, 32) ||
        !unhex(words[10], digest, 32) || !unhex(words[11], message, 32)) {
        check(0, line, "a vote case that does not read");
        return;
    }
    want.index = strtoull(words[4], NULL, 10);
    want.bump = (uint8_t) strtoul(words[5], NULL, 10);
    want.reject = (uint8_t) strtoul(words[6], NULL, 10);
    want.valid_until = strtoull(words[7], NULL, 10);
    leaf = (uint32_t) strtoul(words[8], NULL, 10);

    wire_of(&want, wire);
    check(sv_read(wire, sizeof(wire), &vote) == SV_OK, line, "the vote does not read");
    check(memcmp(&vote, &want, sizeof(vote)) == 0, line, "the vote reads as another");

    sv_proposal(&vote, got);
    check(memcmp(got, proposal, 32) == 0, line, "the proposal's address");
    sv_digest(&vote, leaf, got);
    check(memcmp(got, digest, 32) == 0, line, "the digest");
    sv_signed(got, got);
    check(memcmp(got, message, 32) == 0, line, "the message the key signs");

    check(sv_base58(vote.multisig, text) == strlen(words[12]) && strcmp(text, words[12]) == 0, line,
          "the multisig in base58");
    check(sv_decimal(vote.index, number) == strlen(words[4]) && strcmp(number, words[4]) == 0, line,
          "the index in decimal");
    check(sv_decimal(vote.valid_until, number) == strlen(words[7]) && strcmp(number, words[7]) == 0,
          line, "the last slot in decimal");

    /* Every field counts: change any one and the digest is another. */
    for (size_t at = 0; at < SV_WIRE_LEN; at++) {
        sv_vote_t other;
        uint8_t changed[SV_WIRE_LEN];
        memcpy(changed, wire, sizeof(changed));
        changed[at] ^= 1;
        if (sv_read(changed, sizeof(changed), &other) != SV_OK) {
            continue; /* a vote that never expires */
        }
        sv_digest(&other, leaf, got);
        check(memcmp(got, digest, 32) != 0, line, "a field that does not reach the digest");
    }
    sv_digest(&vote, leaf + 1, got);
    check(memcmp(got, digest, 32) != 0, line, "the leaf does not reach the digest");
}

static void base58_case(unsigned line, char *words[], int count)
{
    uint8_t address[32];
    char text[SV_BASE58_LEN];

    if (count != 3 || !unhex(words[1], address, 32)) {
        check(0, line, "a base58 case that does not read");
        return;
    }
    check(sv_base58(address, text) == strlen(words[2]) && strcmp(text, words[2]) == 0, line,
          "an address in base58");
}

/* What must not be signed, whatever the cases file holds. */
static void refusals(void)
{
    sv_vote_t vote;
    uint8_t wire[SV_WIRE_LEN + 1];
    char number[SV_DECIMAL_LEN];

    memset(wire, 0x11, sizeof(wire));
    wire[105] = 0;
    check(sv_read(wire, SV_WIRE_LEN, &vote) == SV_OK, 0, "a plain vote does not read");
    check(sv_read(wire, SV_WIRE_LEN - 1, &vote) == SV_MALFORMED, 0, "a short vote reads");
    check(sv_read(wire, SV_WIRE_LEN + 1, &vote) == SV_MALFORMED, 0, "a long vote reads");
    wire[105] = 2;
    check(sv_read(wire, SV_WIRE_LEN, &vote) == SV_MALFORMED, 0,
          "a vote that is neither an approval nor a rejection reads");
    wire[105] = 1;
    memset(wire + 106, 0xff, 8);
    check(sv_read(wire, SV_WIRE_LEN, &vote) == SV_NO_EXPIRY, 0, "a vote that never expires reads");
    wire[113] = 0xfe;
    check(sv_read(wire, SV_WIRE_LEN, &vote) == SV_OK && vote.valid_until == UINT64_MAX - 1 &&
              vote.reject == 1,
          0, "the last slot before never");
    check(sv_decimal(0, number) == 1 && strcmp(number, "0") == 0, 0, "zero in decimal");
    check(sv_decimal(UINT64_MAX, number) == 20 && strcmp(number, "18446744073709551615") == 0, 0,
          "the largest number in decimal");
}

int main(int argc, char **argv)
{
    char buffer[2048];
    unsigned line = 0, votes = 0, addresses = 0;
    FILE *file;

    if (argc != 2 || (file = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: vote <cases file>\n");
        return 2;
    }
    while (fgets(buffer, sizeof(buffer), file) != NULL) {
        char *words[16];
        int count = 0;
        line++;
        for (char *word = strtok(buffer, " \r\n"); word != NULL && count < 16;
             word = strtok(NULL, " \r\n")) {
            words[count++] = word;
        }
        if (count == 0) {
            continue;
        }
        if (strcmp(words[0], "vote") == 0) {
            vote_case(line, words, count);
            votes++;
        } else if (strcmp(words[0], "base58") == 0) {
            base58_case(line, words, count);
            addresses++;
        } else {
            check(0, line, "a line that is no case");
        }
    }
    fclose(file);
    check(votes > 0 && addresses > 0, 0, "no case in the file");
    refusals();
    printf("%u votes, %u addresses: %u checks, %u failures\n", votes, addresses, checks, failures);
    return failures == 0 ? 0 : 1;
}
