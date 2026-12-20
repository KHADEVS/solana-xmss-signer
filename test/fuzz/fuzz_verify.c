/*
 * libFuzzer harness: the verifier, for the three schemes. Every buffer it is
 * handed is on the heap and of its exact size, so that AddressSanitizer sees
 * one byte too many. The first byte of an input chooses one of two ways in:
 *
 *   even  the rest is a key, a message and a signature, of any length.
 *         Nothing may be read past their end, and under the real key only a
 *         real signature, as it is, may pass.
 *   odd   a real signature, then changes to make to it. With a change that
 *         changes a byte it must be refused; with none, accepted, at the
 *         leaf that signed it.
 *
 * The real keys and signatures are made once, at start, from fixed seeds.
 *
 * Built and run by scripts/test_fuzz.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xmss_host.h"
#include "xmss_profiles.h"

#define SCHEMES 3
#define SIGNED 4 /* real signatures per scheme */
#define MSG_LEN 32

static const xmss_params_t *const PROFILE[SCHEMES] = {&XMSS_BLUESHIFT_03, &XMSS_BLUESHIFT_04,
                                                      &XMSS_ANZA_DRAFT};
static const uint32_t LEAVES[SIGNED] = {0, 1, 170, 255};

static struct {
    uint8_t pk[XMSS_MAX_N + XMSS_MAX_PARAM];
    uint8_t msg[SIGNED][MSG_LEN];
    uint8_t *sig[SIGNED];
} real[SCHEMES];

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

static void *copy(const uint8_t *from, size_t len)
{
    uint8_t *p = room(len);

    if (len) {
        memcpy(p, from, len);
    }
    return p;
}

/* Is (msg, sig) one of the pairs made at start for scheme s? */
static int is_real(int s, const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len)
{
    int k;

    if (msg_len != MSG_LEN || sig_len != xmss_sig_len(PROFILE[s])) {
        return 0;
    }
    for (k = 0; k < SIGNED; k++) {
        if (memcmp(sig, real[s].sig[k], sig_len) == 0 &&
            memcmp(msg, real[s].msg[k], MSG_LEN) == 0) {
            return 1;
        }
    }
    return 0;
}

/* ---- the real keys and signatures -------------------------------------- */

/* A key takes ten seconds to make under the sanitizers and every worker
 * needs the same ones: the first process writes them to $XMSS_FUZZ_CACHE,
 * the others read them there. What is read is not trusted: see below. */
static int cache(const char *mode)
{
    const char *path = getenv("XMSS_FUZZ_CACHE");
    FILE *f = path ? fopen(path, mode) : NULL;
    int reading = mode[0] == 'r', ok = f != NULL, s, k;

    for (s = 0; ok && s < SCHEMES; s++) {
        size_t len = xmss_sig_len(PROFILE[s]);

        if (reading) {
            ok = fread(real[s].pk, 1, sizeof(real[s].pk), f) == sizeof(real[s].pk) &&
                 fread(real[s].msg, 1, sizeof(real[s].msg), f) == sizeof(real[s].msg);
        } else {
            ok = fwrite(real[s].pk, 1, sizeof(real[s].pk), f) == sizeof(real[s].pk) &&
                 fwrite(real[s].msg, 1, sizeof(real[s].msg), f) == sizeof(real[s].msg);
        }
        for (k = 0; ok && k < SIGNED; k++) {
            if (reading) {
                real[s].sig[k] = room(len);
                ok = fread(real[s].sig[k], 1, len, f) == len;
            } else {
                ok = fwrite(real[s].sig[k], 1, len, f) == len;
            }
        }
    }
    if (f && fclose(f) != 0) {
        ok = 0;
    }
    return ok;
}

static void make(int s)
{
    const xmss_params_t *p = PROFILE[s];
    uint8_t secret[XMSS_SEED_LEN], param[XMSS_MAX_PARAM], r0[XMSS_MAX_SALT], x[XMSS_MAX_CHAINS];
    uint8_t *nodes = calloc(xmss_tree_nodes(p), p->n);
    uint32_t leaf, c;
    uint8_t chain;
    int k;

    if (!nodes || !xmss_params_ok(p)) {
        fail("cannot make a key");
    }
    memset(secret, 0x40 + s, sizeof(secret));
    if (!xmss_derive_parameter(p, secret, param)) {
        memset(param, 0x57, sizeof(param)); /* a scheme where P is an input of its own */
    }
    for (leaf = 0; (leaf >> p->height) == 0; leaf++) {
        xmss_leaf(p, secret, param, leaf, nodes + (size_t) leaf * p->n);
    }
    xmss_tree_build(p, param, nodes);
    memcpy(real[s].pk, nodes + xmss_tree_level(p, p->height) * p->n, p->n);
    memcpy(real[s].pk + p->n, param, p->param_len);
    for (k = 0; k < SIGNED; k++) {
        uint8_t *sig = room(xmss_sig_len(p)), *msg = real[s].msg[k];
        uint8_t *salt = sig + 4, *elements = salt + p->salt_len;

        leaf = LEAVES[k];
        memset(msg, 0x10 * (k + 1) + s, MSG_LEN);
        if (!xmss_salt_base(p, secret, param, leaf, msg, MSG_LEN, r0) ||
            !xmss_search(p, param, leaf, msg, MSG_LEN, r0, &c)) {
            fail("no accepted salt");
        }
        sig[0] = (uint8_t) (leaf >> 24);
        sig[1] = (uint8_t) (leaf >> 16);
        sig[2] = (uint8_t) (leaf >> 8);
        sig[3] = (uint8_t) leaf;
        xmss_salt_add(r0, p->salt_len, c, salt);
        if (!xmss_codeword(p, param, leaf, salt, msg, MSG_LEN, x)) {
            fail("the salt found is refused");
        }
        for (chain = 0; chain < p->chains; chain++) {
            xmss_sign_element(p, secret, param, leaf, chain, x[chain],
                              elements + (size_t) chain * p->n);
        }
        xmss_tree_path(p, nodes, leaf, elements + xmss_elements_len(p));
        real[s].sig[k] = sig;
    }
    free(nodes);
}

/* The real signatures as inputs of the first way in, for the fuzzer to start from. */
static void write_seeds(const char *dir)
{
    int s, k;

    for (s = 0; s < SCHEMES; s++) {
        const xmss_params_t *p = PROFILE[s];

        for (k = 0; k < SIGNED; k++) {
            char path[512];
            FILE *f;

            snprintf(path, sizeof(path), "%s/real-%d-%d", dir, s, k);
            f = fopen(path, "wb");
            if (!f || fputc(0, f) == EOF || fputc(s, f) == EOF ||
                fwrite(real[s].pk, 1, xmss_pk_len(p), f) != xmss_pk_len(p) ||
                fputc(MSG_LEN, f) == EOF || fwrite(real[s].msg[k], 1, MSG_LEN, f) != MSG_LEN ||
                fwrite(real[s].sig[k], 1, xmss_sig_len(p), f) != xmss_sig_len(p) ||
                fclose(f) != 0) {
                fail("cannot write a seed");
            }
        }
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    int s, k;

    (void) argc;
    (void) argv;
    if (!cache("rb")) {
        for (s = 0; s < SCHEMES; s++) {
            make(s);
        }
        if (getenv("XMSS_FUZZ_CACHE") && !cache("wb")) {
            fail("cannot write the cache");
        }
        if (getenv("XMSS_FUZZ_SEEDS")) {
            write_seeds(getenv("XMSS_FUZZ_SEEDS"));
        }
    }
    /* Made here or read from a file, each has to verify at its leaf. */
    for (s = 0; s < SCHEMES; s++) {
        const xmss_params_t *p = PROFILE[s];

        for (k = 0; k < SIGNED; k++) {
            uint32_t leaf = 0xffffffff;

            if (!xmss_verify(p, real[s].pk, real[s].pk + p->n, real[s].msg[k], MSG_LEN,
                             real[s].sig[k], xmss_sig_len(p), &leaf) ||
                leaf != LEAVES[k]) {
                fail("a real signature does not verify");
            }
        }
    }
    return 0;
}

/* key | message length | message | signature: all of the input. */
static void anything(int s, const uint8_t *data, size_t size)
{
    const xmss_params_t *p = PROFILE[s];
    size_t pk_len = xmss_pk_len(p), msg_len, sig_len;
    uint8_t *pk, *msg, *sig;
    uint32_t leaf = 0xffffffff;

    if (size < pk_len + 1) {
        return;
    }
    msg_len = data[pk_len] % 65;
    if (size - pk_len - 1 < msg_len) {
        return;
    }
    sig_len = size - pk_len - 1 - msg_len;
    pk = copy(data, pk_len);
    msg = copy(data + pk_len + 1, msg_len);
    sig = copy(data + pk_len + 1 + msg_len, sig_len);
    /* Under another key nothing is shown: whoever writes the key can write
     * the root that any elements and path lead to, and the fuzzer does, from
     * the comparison it watches. */
    if (xmss_verify(p, pk, pk + p->n, msg, msg_len, sig, sig_len, &leaf) &&
        memcmp(pk, real[s].pk, pk_len) == 0 && !is_real(s, msg, msg_len, sig, sig_len)) {
        fail("bytes that nobody signed are accepted under the real key");
    }
    free(pk);
    free(msg);
    free(sig);
}

/* One byte for the length sent, then changes of three bytes each (place
 * BE16, xor): over the signature and the message under the real key, or,
 * with `key_only`, over the key alone. Never both: a key changed to fit a
 * changed signature is another key. */
static void changed(int s, int k, int key_only, const uint8_t *data, size_t size)
{
    /* the right length four times in eight, else up to 3 bytes fewer or more */
    static const int delta[8] = {0, 0, 0, 0, -1, 1, -3, 2};
    const xmss_params_t *p = PROFILE[s];
    size_t sig_len = xmss_sig_len(p), pk_len = xmss_pk_len(p), all = sig_len + MSG_LEN + pk_len;
    size_t from = key_only ? sig_len + MSG_LEN : 0, span = key_only ? pk_len : sig_len + MSG_LEN;
    size_t sent = sig_len;
    uint8_t *now = room(all), *before = room(all), *sig, *msg, *pk;
    uint32_t leaf = 0xffffffff;
    int ok, differs;

    memcpy(now, real[s].sig[k], sig_len);
    memcpy(now + sig_len, real[s].msg[k], MSG_LEN);
    memcpy(now + sig_len + MSG_LEN, real[s].pk, pk_len);
    memcpy(before, now, all);
    if (size >= 1) {
        if (!key_only) {
            sent = (size_t) ((long) sig_len + delta[data[0] % 8]);
        }
        data++;
        size--;
    }
    for (; size >= 3; data += 3, size -= 3) {
        now[from + (((size_t) data[0] << 8) | data[1]) % span] ^= data[2];
    }
    differs = memcmp(now, before, all) != 0 || sent != sig_len;

    sig = room(sent);
    memset(sig, 0, sent);
    memcpy(sig, now, sent < sig_len ? sent : sig_len);
    msg = copy(now + sig_len, MSG_LEN);
    pk = copy(now + sig_len + MSG_LEN, pk_len);
    ok = xmss_verify(p, pk, pk + p->n, msg, MSG_LEN, sig, sent, &leaf);
    if (differs && ok) {
        fail("a changed signature, message or key is accepted");
    }
    if (!differs && (!ok || leaf != LEAVES[k])) {
        fail("the real signature is refused");
    }
    free(now);
    free(before);
    free(sig);
    free(msg);
    free(pk);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int s;

    if (size < 2) {
        return 0;
    }
    s = data[1] % SCHEMES;
    if ((data[0] & 1) == 0) {
        anything(s, data + 2, size - 2);
    } else {
        changed(s, (data[1] / SCHEMES) % SIGNED, (data[0] & 2) != 0, data + 2, size - 2);
    }
    return 0;
}
