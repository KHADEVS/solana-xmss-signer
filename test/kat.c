/*
 * Known-answer tests: the core against the vectors published by the other
 * implementations of the scheme, byte for byte.
 *
 * Input: a text file, one case per line (see scripts/kat_to_lines.py).
 *
 *   verify <params> <public key> <message> <signature> <1|0>
 *   sign   <params> <kdf> <secret> <P> <leaf> <message> <salt> <signature> <public key>
 *
 * A `sign` case rebuilds the whole key from its secret, signs, and expects
 * the published signature and public key exactly.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xmss_core.h"
#include "xmss_host.h"
#include "xmss_profiles.h"

#define LINE_MAX_LEN 16384
#define MAX_SIG 2048

static int failures;
static int checks;

static void check(int ok, const char *what, long line)
{
    checks++;
    if (!ok) {
        failures++;
        fprintf(stderr, "FAIL line %ld: %s\n", line, what);
    }
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex into out (at most max bytes). Returns the length, or -1. */
static long unhex(const char *s, uint8_t *out, size_t max)
{
    size_t n = strlen(s);
    size_t i;

    if (n % 2 != 0 || n / 2 > max) {
        return -1;
    }
    for (i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t) (hi * 16 + lo);
    }
    return (long) (n / 2);
}

static int profile(const char *name, xmss_params_t *out)
{
    if (strcmp(name, "bs03") == 0) {
        *out = XMSS_BLUESHIFT_03;
    } else if (strcmp(name, "bs04") == 0) {
        *out = XMSS_BLUESHIFT_04;
    } else if (strcmp(name, "anza03") == 0) {
        *out = XMSS_ANZA_DRAFT;
    } else {
        return 0;
    }
    return 1;
}

static int kdf(const char *name, uint8_t *out)
{
    if (strcmp(name, "bs") == 0) {
        *out = XMSS_KDF_BLUESHIFT;
    } else if (strcmp(name, "anza") == 0) {
        *out = XMSS_KDF_ANZA;
    } else if (strcmp(name, "raw") == 0) {
        *out = XMSS_KDF_RAW;
    } else {
        return 0;
    }
    return 1;
}

/* ---- one key at a time, kept between consecutive cases ---------------- */

static struct {
    char id[512];
    xmss_params_t prm;
    uint8_t param[XMSS_MAX_PARAM];
    uint8_t *secret;
    uint8_t *nodes;
} key;

static int load_key(const char *params, const char *kdf_name, const char *secret_spec,
                    const char *param_spec)
{
    char id[512];
    size_t leaves, raw_len, i;

    snprintf(id, sizeof(id), "%s|%s|%s|%s", params, kdf_name, secret_spec, param_spec);
    if (key.secret && strcmp(id, key.id) == 0) {
        return 1;
    }
    free(key.secret);
    free(key.nodes);
    memset(&key, 0, sizeof(key));

    if (!profile(params, &key.prm) || !kdf(kdf_name, &key.prm.kdf) || !xmss_params_ok(&key.prm)) {
        return 0;
    }
    leaves = (size_t) 1 << key.prm.height;
    raw_len = leaves * xmss_elements_len(&key.prm);
    key.secret = calloc(1, raw_len > 64 ? raw_len : 64);
    key.nodes = calloc(xmss_tree_nodes(&key.prm), key.prm.n);
    if (!key.secret || !key.nodes) {
        return 0;
    }
    if (strcmp(secret_spec, "pat251x7") == 0) {
        /* solana-xmss 0.1.0's test key: chain-start byte i = (i mod 251) xor 7. */
        if (key.prm.kdf != XMSS_KDF_RAW) {
            return 0;
        }
        for (i = 0; i < raw_len; i++) {
            key.secret[i] = (uint8_t) ((i % 251) ^ 7);
        }
    } else if (strncmp(secret_spec, "hex:", 4) == 0) {
        long want = key.prm.kdf == XMSS_KDF_ANZA ? key.prm.n : XMSS_SEED_LEN;
        if (key.prm.kdf == XMSS_KDF_RAW || unhex(secret_spec + 4, key.secret, 64) != want) {
            return 0;
        }
    } else {
        return 0;
    }
    if (strcmp(param_spec, "derive") == 0) {
        if (!xmss_derive_parameter(&key.prm, key.secret, key.param)) {
            return 0;
        }
    } else if (strncmp(param_spec, "hex:", 4) != 0 ||
               unhex(param_spec + 4, key.param, sizeof(key.param)) != key.prm.param_len) {
        return 0;
    }
    for (i = 0; i < leaves; i++) {
        xmss_leaf(&key.prm, key.secret, key.param, (uint32_t) i, key.nodes + i * key.prm.n);
    }
    xmss_tree_build(&key.prm, key.param, key.nodes);
    snprintf(key.id, sizeof(key.id), "%s", id);
    return 1;
}

/* Sign as the device and the host do together. Returns the signature length, or 0. */
static size_t sign(uint32_t leaf, const uint8_t *msg, size_t msg_len, const uint8_t *salt,
                   uint8_t *sig)
{
    const xmss_params_t *p = &key.prm;
    uint8_t x[XMSS_MAX_CHAINS];
    uint8_t *out = sig;
    uint8_t i;

    if ((leaf >> p->height) != 0 || !xmss_codeword(p, key.param, leaf, salt, msg, msg_len, x)) {
        return 0;
    }
    *out++ = (uint8_t) (leaf >> 24);
    *out++ = (uint8_t) (leaf >> 16);
    *out++ = (uint8_t) (leaf >> 8);
    *out++ = (uint8_t) leaf;
    memcpy(out, salt, p->salt_len);
    out += p->salt_len;
    for (i = 0; i < p->chains; i++) {
        xmss_sign_element(p, key.secret, key.param, leaf, i, x[i], out);
        out += p->n;
    }
    xmss_tree_path(p, key.nodes, leaf, out);
    out += (size_t) p->height * p->n;
    return (size_t) (out - sig);
}

static void case_sign(char **f, long line)
{
    static uint8_t want_sig[MAX_SIG], got_sig[MAX_SIG], want_pk[64], msg[256], salt[XMSS_MAX_SALT];
    long want_len, pk_len, msg_len;
    size_t got_len;
    uint32_t leaf, verified_at = 0xffffffff, c = 0;
    const xmss_params_t *p = &key.prm;
    const uint8_t *root;

    if (!load_key(f[1], f[2], f[3], f[4])) {
        check(0, "cannot load the key", line);
        return;
    }
    leaf = (uint32_t) strtoul(f[5], NULL, 10);
    msg_len = unhex(f[6], msg, sizeof(msg));
    want_len = unhex(f[8], want_sig, sizeof(want_sig));
    pk_len = unhex(f[9], want_pk, sizeof(want_pk));
    if (msg_len < 0 || want_len < 0 || pk_len < 0) {
        check(0, "bad hex", line);
        return;
    }
    if (strcmp(f[7], "auto") == 0) {
        /* The device gives the salt base, the host finds the counter. */
        uint8_t r0[XMSS_MAX_SALT];
        if (!xmss_salt_base(p, key.secret, key.param, leaf, msg, (size_t) msg_len, r0) ||
            !xmss_search(p, key.param, leaf, msg, (size_t) msg_len, r0, &c)) {
            check(0, "no accepted salt", line);
            return;
        }
        xmss_salt_add(r0, p->salt_len, c, salt);
    } else if (strncmp(f[7], "hex:", 4) != 0 || unhex(f[7] + 4, salt, sizeof(salt)) != p->salt_len) {
        check(0, "bad salt", line);
        return;
    }
    root = key.nodes + xmss_tree_level(p, p->height) * p->n;
    check((size_t) pk_len == xmss_pk_len(p) && memcmp(want_pk, root, p->n) == 0 &&
              memcmp(want_pk + p->n, key.param, p->param_len) == 0,
          "public key differs from the published one", line);
    got_len = sign(leaf, msg, (size_t) msg_len, salt, got_sig);
    check(got_len == (size_t) want_len && got_len != 0 && memcmp(got_sig, want_sig, got_len) == 0,
          "signature differs from the published one", line);
    check(xmss_verify(p, root, key.param, msg, (size_t) msg_len, got_sig, got_len, &verified_at) &&
              verified_at == leaf,
          "own signature does not verify", line);
}

static void case_verify(char **f, long line)
{
    static uint8_t pk[64], msg[256], sig[MAX_SIG];
    xmss_params_t prm;
    long pk_len, msg_len, sig_len;
    int expect, got;

    if (!profile(f[1], &prm)) {
        check(0, "unknown parameter set", line);
        return;
    }
    pk_len = unhex(f[2], pk, sizeof(pk));
    msg_len = unhex(f[3], msg, sizeof(msg));
    sig_len = unhex(f[4], sig, sizeof(sig));
    expect = atoi(f[5]);
    if (pk_len != (long) xmss_pk_len(&prm) || msg_len < 0 || sig_len < 0) {
        check(0, "bad hex", line);
        return;
    }
    got = xmss_verify(&prm, pk, pk + prm.n, msg, (size_t) msg_len, sig, (size_t) sig_len, NULL);
    check(got == expect, expect ? "valid signature refused" : "invalid signature accepted", line);
}

/* ---- checks that need no file ----------------------------------------- */

static void self_tests(void)
{
    static const uint8_t keccak_empty[32] = {0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
                                             0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
                                             0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
                                             0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70};
    static const uint8_t sha256_abc[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                                           0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                           0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                                           0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    uint8_t h[32], big[300], a[4] = {0x00, 0xff, 0xff, 0xfe}, b[4];
    xh_ctx ctx;
    size_t i;

    xh_init(&ctx, XMSS_HASH_KECCAK256);
    xh_final(&ctx, h);
    check(memcmp(h, keccak_empty, 32) == 0, "Keccak-256 of the empty string", 0);

    xh_init(&ctx, XMSS_HASH_SHA256);
    xh_update(&ctx, (const uint8_t *) "abc", 3);
    xh_final(&ctx, h);
    check(memcmp(h, sha256_abc, 32) == 0, "SHA-256 of abc", 0);

    /* Splitting the input must not change a hash, across block borders too. */
    for (i = 0; i < sizeof(big); i++) {
        big[i] = (uint8_t) (i * 7 + 1);
    }
    for (i = 0; i < 2; i++) {
        uint8_t whole[32], parts[32];
        size_t cut;
        xh_init(&ctx, (uint8_t) i);
        xh_update(&ctx, big, sizeof(big));
        xh_final(&ctx, whole);
        for (cut = 0; cut <= sizeof(big); cut += 17) {
            xh_init(&ctx, (uint8_t) i);
            xh_update(&ctx, big, cut);
            xh_update(&ctx, big + cut, sizeof(big) - cut);
            xh_final(&ctx, parts);
            check(memcmp(whole, parts, 32) == 0, "split hash input", 0);
        }
    }

    xmss_salt_add(a, 4, 3, b); /* 0x00fffffe + 3 = 0x01000001 */
    check(b[0] == 0x01 && b[1] == 0x00 && b[2] == 0x00 && b[3] == 0x01, "salt carry", 0);
    xmss_salt_add(a, 4, 0, b);
    check(memcmp(a, b, 4) == 0, "salt plus zero", 0);
}

/* Every byte of a signature and of a key matters. */
static void tamper_test(const char *params)
{
    static uint8_t sig[MAX_SIG];
    uint8_t msg[32], r0[XMSS_MAX_SALT], salt[XMSS_MAX_SALT], pk[64];
    const xmss_params_t *p = &key.prm;
    const uint8_t *root;
    uint32_t c, leaf = 77;
    size_t len, i;

    if (!load_key(params, "bs",
                  "hex:0101010101010101010101010101010101010101010101010101010101010101",
                  "derive")) {
        check(0, "tamper: cannot load the key", 0);
        return;
    }
    memset(msg, 0xa7, sizeof(msg));
    root = key.nodes + xmss_tree_level(p, p->height) * p->n;
    if (!xmss_salt_base(p, key.secret, key.param, leaf, msg, sizeof(msg), r0) ||
        !xmss_search(p, key.param, leaf, msg, sizeof(msg), r0, &c)) {
        check(0, "tamper: no accepted salt", 0);
        return;
    }
    xmss_salt_add(r0, p->salt_len, c, salt);
    len = sign(leaf, msg, sizeof(msg), salt, sig);
    check(len == xmss_sig_len(p), "tamper: signature length", 0);
    check(xmss_verify(p, root, key.param, msg, sizeof(msg), sig, len, NULL), "tamper: untouched",
          0);
    for (i = 0; i < len; i++) {
        sig[i] ^= 1;
        check(!xmss_verify(p, root, key.param, msg, sizeof(msg), sig, len, NULL),
              "tamper: flipped signature byte accepted", (long) i);
        sig[i] ^= 1;
    }
    memcpy(pk, root, p->n);
    memcpy(pk + p->n, key.param, p->param_len);
    for (i = 0; i < xmss_pk_len(p); i++) {
        pk[i] ^= 1;
        check(!xmss_verify(p, pk, pk + p->n, msg, sizeof(msg), sig, len, NULL),
              "tamper: flipped key byte accepted", (long) i);
        pk[i] ^= 1;
    }
    msg[31] ^= 1;
    check(!xmss_verify(p, root, key.param, msg, sizeof(msg), sig, len, NULL),
          "tamper: other message accepted", 0);
    msg[31] ^= 1;
    check(!xmss_verify(p, root, key.param, msg, sizeof(msg), sig, len - 1, NULL),
          "tamper: short signature accepted", 0);
    printf("  %s: counter %lu found the salt, %lu-byte signature, every flipped byte refused\n",
           params, (unsigned long) c, (unsigned long) len);
}

static int run_file(const char *path)
{
    static char line[LINE_MAX_LEN];
    FILE *in = fopen(path, "r");
    long n = 0, signs = 0, verifies = 0;
    int before = failures;

    if (!in) {
        perror(path);
        return 0;
    }
    while (fgets(line, sizeof(line), in)) {
        char *f[11];
        int nf = 0;
        char *tok;

        n++;
        if (!strchr(line, '\n') && !feof(in)) {
            check(0, "line too long", n);
            break;
        }
        for (tok = strtok(line, " \r\n"); tok && nf < 11; tok = strtok(NULL, " \r\n")) {
            f[nf++] = tok;
        }
        if (nf == 0 || f[0][0] == '#') {
            continue;
        }
        if (strcmp(f[0], "verify") == 0 && nf == 6) {
            case_verify(f, n);
            verifies++;
        } else if (strcmp(f[0], "sign") == 0 && nf == 10) {
            case_sign(f, n);
            signs++;
        } else {
            check(0, "unreadable case", n);
        }
    }
    fclose(in);
    printf("%s: %ld signing cases, %ld verification cases, %d failures\n", path, signs, verifies,
           failures - before);
    /* A file with no case in it proves nothing. */
    return signs + verifies > 0;
}

int main(int argc, char **argv)
{
    int i;

    if (argc < 2) {
        fprintf(stderr, "usage: kat <cases.txt>...\n");
        return 2;
    }
    self_tests();
    tamper_test("bs03");
    tamper_test("bs04");
    for (i = 1; i < argc; i++) {
        if (!run_file(argv[i])) {
            fprintf(stderr, "%s: no case could be read\n", argv[i]);
            return 2;
        }
    }
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
