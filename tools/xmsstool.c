/*
 * The host's side of a signature, and a verifier, on the command line.
 *
 *   xmsstool search <scheme> <P> <leaf> <message> <R0> [from]
 *       The first counter c >= from for which R0 + c is an accepted salt.
 *       Prints c and the number of salts tried. No secret involved.
 *
 *   xmsstool verify <scheme> <public key> <message> <signature>
 *       Prints the leaf the signature is at, or fails.
 *
 *   xmsstool pk <scheme> <secret> [P]
 *       The public key of a secret, for tests: builds the whole tree.
 *       P is derived from the secret where the scheme derives it.
 *
 * Schemes: bs03, bs04, anza03. Values are hex.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xmss_core.h"
#include "xmss_profiles.h"

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static long unhex(const char *s, uint8_t *out, size_t max)
{
    size_t n = strlen(s), i;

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

/* A number in decimal digits, nothing else, that 32 bits hold. */
static int number(const char *s, uint32_t *out)
{
    uint64_t v = 0;

    if (!*s) {
        return 0;
    }
    for (; *s; s++) {
        if (*s < '0' || *s > '9') {
            return 0;
        }
        v = v * 10 + (uint64_t) (*s - '0');
        if (v > UINT32_MAX) {
            return 0;
        }
    }
    *out = (uint32_t) v;
    return 1;
}

static void print_hex(const uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
}

static const xmss_params_t *scheme(const char *name)
{
    if (strcmp(name, "bs03") == 0) return &XMSS_BLUESHIFT_03;
    if (strcmp(name, "bs04") == 0) return &XMSS_BLUESHIFT_04;
    if (strcmp(name, "anza03") == 0) return &XMSS_ANZA_DRAFT;
    return NULL;
}

static int fail(const char *why)
{
    fprintf(stderr, "xmsstool: %s\n", why);
    return 2;
}

static int cmd_search(const xmss_params_t *p, int argc, char **argv)
{
    uint8_t param[XMSS_MAX_PARAM], msg[256], r0[XMSS_MAX_SALT], salt[XMSS_MAX_SALT];
    uint8_t x[XMSS_MAX_CHAINS];
    long msg_len;
    uint32_t leaf, c, from = 0;

    if (argc < 4) {
        return fail("search needs <P> <leaf> <message> <R0> [from]");
    }
    msg_len = unhex(argv[2], msg, sizeof(msg));
    if (unhex(argv[0], param, sizeof(param)) != p->param_len || !number(argv[1], &leaf) ||
        leaf >> p->height != 0 || msg_len < 0 ||
        unhex(argv[3], r0, sizeof(r0)) != p->salt_len ||
        (argc > 4 && !number(argv[4], &from))) {
        return fail("bad value");
    }
    for (c = from; c < p->max_trials; c++) {
        xmss_salt_add(r0, p->salt_len, c, salt);
        if (xmss_codeword(p, param, leaf, salt, msg, (size_t) msg_len, x)) {
            printf("%lu %lu\n", (unsigned long) c, (unsigned long) (c - from + 1));
            return 0;
        }
    }
    return fail("no accepted salt below the bound");
}

static int cmd_verify(const xmss_params_t *p, int argc, char **argv)
{
    static uint8_t sig[4096];
    uint8_t pk[XMSS_MAX_N + XMSS_MAX_PARAM], msg[256];
    long msg_len, sig_len;
    uint32_t leaf;

    if (argc < 3) {
        return fail("verify needs <public key> <message> <signature>");
    }
    msg_len = unhex(argv[1], msg, sizeof(msg));
    sig_len = unhex(argv[2], sig, sizeof(sig));
    if (unhex(argv[0], pk, sizeof(pk)) != (long) xmss_pk_len(p) || msg_len < 0 || sig_len < 0) {
        return fail("bad value");
    }
    if (!xmss_verify(p, pk, pk + p->n, msg, (size_t) msg_len, sig, (size_t) sig_len, &leaf)) {
        printf("invalid\n");
        return 1;
    }
    printf("valid at leaf %lu\n", (unsigned long) leaf);
    return 0;
}

static int cmd_pk(const xmss_params_t *p, int argc, char **argv)
{
    uint8_t secret[64], param[XMSS_MAX_PARAM];
    uint8_t *nodes;
    size_t i, leaves = (size_t) 1 << p->height;
    long want = p->kdf == XMSS_KDF_ANZA ? p->n : XMSS_SEED_LEN;

    if (argc < 1 || unhex(argv[0], secret, sizeof(secret)) != want) {
        return fail("pk needs the scheme's secret");
    }
    if (!xmss_derive_parameter(p, secret, param) &&
        (argc < 2 || unhex(argv[1], param, sizeof(param)) != p->param_len)) {
        return fail("this scheme needs P as well");
    }
    nodes = calloc(xmss_tree_nodes(p), p->n);
    if (!nodes) {
        return fail("no memory");
    }
    for (i = 0; i < leaves; i++) {
        xmss_leaf(p, secret, param, (uint32_t) i, nodes + i * p->n);
    }
    xmss_tree_build(p, param, nodes);
    print_hex(nodes + xmss_tree_level(p, p->height) * p->n, p->n);
    print_hex(param, p->param_len);
    printf("\n");
    free(nodes);
    return 0;
}

int main(int argc, char **argv)
{
    const xmss_params_t *p;

    if (argc < 3) {
        return fail("usage: xmsstool search|verify|pk <scheme> ...");
    }
    p = scheme(argv[2]);
    if (!p || !xmss_params_ok(p)) {
        return fail("unknown scheme");
    }
    if (strcmp(argv[1], "search") == 0) {
        return cmd_search(p, argc - 3, argv + 3);
    }
    if (strcmp(argv[1], "verify") == 0) {
        return cmd_verify(p, argc - 3, argv + 3);
    }
    if (strcmp(argv[1], "pk") == 0) {
        return cmd_pk(p, argc - 3, argv + 3);
    }
    return fail("unknown command");
}
