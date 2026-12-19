/*
 * The device's reading of a migration to another XMSS key, against Vector's
 * SDK.
 *
 *   migrate <cases file>
 *
 * Each case is a migration and what Vector's SDK gives for it
 * (demo/squads/src/vectors.rs wrote them). From the fields a host sends and
 * the new public key, core/vector_migrate.c must find the same hash of the
 * key, the same digest and the same message to sign.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vector_migrate.h"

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

/* The migration as a host sends it. */
static void wire_of(const vm_migration_t *migration, uint8_t wire[VM_WIRE_LEN])
{
    memcpy(wire, migration->account, 32);
    memcpy(wire + 32, migration->nonce, 32);
    memcpy(wire + 64, migration->payer, 32);
    for (int i = 0; i < 8; i++) {
        wire[96 + i] = (uint8_t) (migration->valid_until >> (8 * (7 - i)));
    }
}

static void migrate_case(unsigned line, char *words[], int count)
{
    vm_migration_t want, migration;
    uint8_t wire[VM_WIRE_LEN];
    uint8_t public_key[VM_PUBLIC_KEY_LEN];
    uint8_t key_hash[32], digest[32], message[32];
    uint8_t hash[32], got[32];
    uint32_t leaf;

    memset(&want, 0, sizeof(want));
    if (count != 10 || !unhex(words[1], want.account, 32) || !unhex(words[2], want.nonce, 32) ||
        !unhex(words[3], want.payer, 32) || !unhex(words[4], public_key, sizeof(public_key)) ||
        !unhex(words[7], key_hash, 32) || !unhex(words[8], digest, 32) ||
        !unhex(words[9], message, 32)) {
        check(0, line, "a migration case that does not read");
        return;
    }
    want.valid_until = strtoull(words[5], NULL, 10);
    leaf = (uint32_t) strtoul(words[6], NULL, 10);

    wire_of(&want, wire);
    check(vm_read(wire, sizeof(wire), &migration) == VM_OK, line, "the migration does not read");
    check(memcmp(&migration, &want, sizeof(migration)) == 0, line,
          "the migration reads as another");

    vm_key_hash(public_key, hash);
    check(memcmp(hash, key_hash, 32) == 0, line, "the hash of the new key");
    vm_digest(&migration, public_key, leaf, got);
    check(memcmp(got, digest, 32) == 0, line, "the digest");
    vm_signed(got, got);
    check(memcmp(got, message, 32) == 0, line, "the message the key signs");

    /* Every field counts: change any one and the digest is another. */
    for (size_t at = 0; at < VM_WIRE_LEN; at++) {
        vm_migration_t other;
        uint8_t changed[VM_WIRE_LEN];
        memcpy(changed, wire, sizeof(changed));
        changed[at] ^= 1;
        if (vm_read(changed, sizeof(changed), &other) != VM_OK) {
            continue; /* a migration that never expires */
        }
        vm_digest(&other, public_key, leaf, got);
        check(memcmp(got, digest, 32) != 0, line, "a field that does not reach the digest");
    }
    /* And every byte of the new key. */
    for (size_t at = 0; at < sizeof(public_key); at++) {
        uint8_t other[32];
        public_key[at] ^= 1;
        vm_key_hash(public_key, other);
        check(memcmp(other, hash, 32) != 0, line, "a byte of the key that does not reach its hash");
        vm_digest(&migration, public_key, leaf, got);
        public_key[at] ^= 1;
        check(memcmp(got, digest, 32) != 0, line, "a byte of the key that does not reach the digest");
    }
    vm_digest(&migration, public_key, leaf + 1, got);
    check(memcmp(got, digest, 32) != 0, line, "the leaf does not reach the digest");
}

/* What must not be signed, whatever the cases file holds. */
static void refusals(void)
{
    vm_migration_t migration;
    uint8_t wire[VM_WIRE_LEN + 1];

    memset(wire, 0x11, sizeof(wire));
    check(vm_read(wire, VM_WIRE_LEN, &migration) == VM_OK, 0, "a plain migration does not read");
    check(vm_read(wire, VM_WIRE_LEN - 1, &migration) == VM_MALFORMED, 0, "a short migration reads");
    check(vm_read(wire, VM_WIRE_LEN + 1, &migration) == VM_MALFORMED, 0, "a long migration reads");
    memset(wire + 96, 0xff, 8);
    check(vm_read(wire, VM_WIRE_LEN, &migration) == VM_NO_EXPIRY, 0,
          "a migration that never expires reads");
    wire[103] = 0xfe;
    check(vm_read(wire, VM_WIRE_LEN, &migration) == VM_OK &&
              migration.valid_until == UINT64_MAX - 1,
          0, "the last slot before never");
}

int main(int argc, char **argv)
{
    char buffer[2048];
    unsigned line = 0, migrations = 0, last_leaf = 0;
    FILE *file;

    if (argc != 2 || (file = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: migrate <cases file>\n");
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
        if (strcmp(words[0], "migrate") == 0) {
            migrate_case(line, words, count);
            migrations++;
            last_leaf += count == 10 && strcmp(words[6], "255") == 0;
        } else {
            check(0, line, "a line that is no case");
        }
    }
    fclose(file);
    check(migrations > 0, 0, "no case in the file");
    check(last_leaf > 0, 0, "no migration at a key's last leaf");
    refusals();
    printf("%u migrations: %u checks, %u failures\n", migrations, checks, failures);
    return failures == 0 ? 0 : 1;
}
