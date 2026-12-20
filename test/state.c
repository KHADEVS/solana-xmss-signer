/*
 * The signer's state against a flash that fails.
 *
 * A random host drives xs_start / xs_finish / xs_set_start through many
 * lives of a key. In two lives out of three the simulated flash loses power
 * during writes (before the write, in the middle of it, or right after it),
 * and in one of those it also loses whole pages at rest. After every answer
 * the signer gives, the test checks what it promised:
 *
 *   1. a leaf opens its chains for at most one (message, counter) pair;
 *   2. a leaf gives its salt base for at most one message;
 *   3. leaves only go up, and never below a start the user set;
 *   4. what comes out is a valid one-time signature of the reserved message.
 *
 * In the lives without faults the signer must also do exactly what a plain
 * model of it says, answer by answer.
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xmss_host.h"
#include "xmss_profiles.h"
#include "xmss_signer.h"

/* ---- randomness the run can be repeated with -------------------------- */

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t rnd(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545f4914f6cdd1dULL;
}

static uint32_t below(uint32_t n)
{
    return (uint32_t) (rnd() % n);
}

static void fill(uint8_t *out, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        out[i] = (uint8_t) rnd();
    }
}

/* ---- the flash -------------------------------------------------------- */

enum {
    CUT_BEFORE,
    CUT_GARBAGE,
    CUT_ERASED_00,
    CUT_ERASED_FF,
    CUT_PREFIX,
    CUT_BITS,
    CUT_AFTER,
    CUT_KINDS
};

static xs_record_t flash[2];
static jmp_buf power_lost;
static int cuts_on;       /* this life loses power during writes */
static long writes, cuts; /* totals, to show the faults really happened */
static long cut_by_kind[CUT_KINDS];

void xs_store_read(uint8_t copy, xs_record_t *out)
{
    *out = flash[copy];
}

void xs_store_write(uint8_t copy, const xs_record_t *in)
{
    writes++;
    if (cuts_on && below(100) < 15) {
        int kind = (int) below(CUT_KINDS);
        size_t k;

        switch (kind) {
            case CUT_BEFORE:
                break;
            case CUT_GARBAGE:
                fill((uint8_t *) &flash[copy], sizeof(xs_record_t));
                break;
            case CUT_ERASED_00:
                memset(&flash[copy], 0x00, sizeof(xs_record_t));
                break;
            case CUT_ERASED_FF:
                memset(&flash[copy], 0xff, sizeof(xs_record_t));
                break;
            case CUT_PREFIX: /* the first bytes are new, the rest is still old */
                k = below((uint32_t) sizeof(xs_record_t));
                memcpy(&flash[copy], in, k);
                break;
            case CUT_BITS: /* the new record, but a few bits did not take */
                flash[copy] = *in;
                for (k = 1 + below(6); k > 0; k--) {
                    ((uint8_t *) &flash[copy])[below((uint32_t) sizeof(xs_record_t))] ^=
                        (uint8_t) (1u << below(8));
                }
                break;
            default:
                flash[copy] = *in;
                break;
        }
        cuts++;
        cut_by_kind[kind]++;
        longjmp(power_lost, 1);
    }
    flash[copy] = *in;
}

/* ---- what the signer has let out, per leaf ---------------------------- */

#define LEAVES 256

static struct {
    int r0_out;
    uint8_t r0_msg[XS_MSG_LEN];
    int sig_out;
    uint32_t sig_c;
} seen[LEAVES];

static int start_asked;     /* the user was asked for a start in this life */
static int any_out;         /* a leaf has been given out in this life */
static uint32_t top;        /* the highest leaf given out */
static uint32_t user_floor; /* the highest start the user set */

static long failures, checks;
static long life_no, op_no;

static void expect(int ok, const char *what)
{
    checks++;
    if (!ok) {
        failures++;
        if (failures <= 20) {
            fprintf(stderr, "FAIL life %ld op %ld: %s\n", life_no, op_no, what);
        }
    }
}

/* ---- the key ---------------------------------------------------------- */

static const xmss_params_t *P = &XMSS_BLUESHIFT_03;
static uint8_t secret[XMSS_SEED_LEN];
static uint8_t param[XMSS_MAX_PARAM];
static xs_key_t key;

/* The n-th counter (from 0) that gives an accepted salt, or max_trials. */
static uint32_t nth_accepted(uint32_t leaf, const uint8_t *msg, unsigned n)
{
    uint8_t r0[XMSS_MAX_SALT], salt[XMSS_MAX_SALT], x[XMSS_MAX_CHAINS];
    uint32_t c;

    xmss_salt_base(P, secret, param, leaf, msg, XS_MSG_LEN, r0);
    for (c = 0; c < P->max_trials; c++) {
        xmss_salt_add(r0, P->salt_len, c, salt);
        if (xmss_codeword(P, param, leaf, salt, msg, XS_MSG_LEN, x) && n-- == 0) {
            return c;
        }
    }
    return P->max_trials;
}

/* ---- a plain model, for the lives without faults ---------------------- */

static struct {
    int started;
    uint32_t next;
    int status;
    uint8_t msg[XS_MSG_LEN];
    uint32_t c;
} model;

static int model_set_start(uint32_t leaf)
{
    if (leaf > LEAVES) {
        return XS_BAD_LEAF;
    }
    if (model.started && (leaf < model.next || (leaf == model.next && model.status == XS_IDLE))) {
        return XS_OK;
    }
    model.started = 1;
    model.next = leaf;
    model.status = XS_IDLE;
    return XS_OK;
}

static int model_start(const uint8_t *msg, uint32_t *leaf)
{
    if (!model.started) {
        return XS_NO_START;
    }
    if (model.status != XS_IDLE && memcmp(model.msg, msg, XS_MSG_LEN) == 0) {
        *leaf = model.next - 1;
        return XS_OK;
    }
    if (model.next >= LEAVES) {
        return XS_EXHAUSTED;
    }
    *leaf = model.next++;
    model.status = XS_RESERVED;
    memcpy(model.msg, msg, XS_MSG_LEN);
    return XS_OK;
}

static int model_finish(uint32_t c, uint32_t *leaf)
{
    uint8_t r0[XMSS_MAX_SALT], salt[XMSS_MAX_SALT], x[XMSS_MAX_CHAINS];

    if (!model.started) {
        return XS_NO_START;
    }
    if (model.status == XS_IDLE) {
        return XS_NOT_RESERVED;
    }
    if (c >= P->max_trials) {
        return XS_OUT_OF_BOUND;
    }
    xmss_salt_base(P, secret, param, model.next - 1, model.msg, XS_MSG_LEN, r0);
    xmss_salt_add(r0, P->salt_len, c, salt);
    if (!xmss_codeword(P, param, model.next - 1, salt, model.msg, XS_MSG_LEN, x)) {
        return XS_NOT_ACCEPTED;
    }
    if (model.status == XS_SIGNED && model.c != c) {
        return XS_OTHER_SALT;
    }
    model.status = XS_SIGNED;
    model.c = c;
    *leaf = model.next - 1;
    return XS_OK;
}

/* ---- one life --------------------------------------------------------- */

/* The model knows a key that was never told where to start. The signer tells
 * two cases of it apart: a slot with no record, and a slot where a record was
 * and is damaged (here: what the life before left). Both sign nothing. */
static int same(int got, int want)
{
    if (got == XS_RECORD_LOST) {
        got = XS_NO_START;
    }
    return got == want;
}

/* Whatever the signer lets out, both copies of the record already allow it. */
static void both_copies_agree(void)
{
    expect(memcmp(&flash[0], &flash[1], sizeof(xs_record_t)) == 0,
           "an answer left while the two copies of the record differed");
}

static long starts_ok, finishes_ok, retries, refused_other_salt, sets_ok, pages_lost;

static void after_start(uint32_t leaf, const uint8_t *msg, const uint8_t *r0)
{
    uint8_t want[XMSS_MAX_SALT];

    starts_ok++;
    both_copies_agree();
    expect(start_asked, "a key signed before it was told where to start");
    expect(leaf < LEAVES, "a leaf outside the tree was given out");
    if (leaf >= LEAVES) {
        return;
    }
    expect(leaf >= user_floor, "a leaf below the start the user set");
    expect(!any_out || leaf >= top, "a leaf below one already given out");
    if (seen[leaf].r0_out) {
        expect(memcmp(seen[leaf].r0_msg, msg, XS_MSG_LEN) == 0,
               "one leaf gave its salt base for two messages");
        retries++;
    }
    seen[leaf].r0_out = 1;
    memcpy(seen[leaf].r0_msg, msg, XS_MSG_LEN);
    xmss_salt_base(P, secret, param, leaf, msg, XS_MSG_LEN, want);
    expect(memcmp(want, r0, P->salt_len) == 0, "wrong salt base");
    any_out = 1;
    if (leaf > top) {
        top = leaf;
    }
}

static void after_finish(uint32_t leaf, uint32_t c, const uint8_t *ots)
{
    uint8_t r0[XMSS_MAX_SALT], salt[XMSS_MAX_SALT], from_sig[XMSS_MAX_N], real[XMSS_MAX_N];
    xs_record_t rec;
    int was = cuts_on, loaded;

    finishes_ok++;
    both_copies_agree();
    /* What the flash says the leaf was signed for. */
    cuts_on = 0;
    loaded = xs_load(&key, &rec);
    cuts_on = was;
    expect(loaded == XS_OK && rec.status == XS_SIGNED && rec.c == c && rec.next_leaf == leaf + 1,
           "a signature left before the record said so");
    expect(leaf < LEAVES && (!any_out || leaf >= top), "signed a leaf below one already given out");
    if (leaf >= LEAVES || loaded != XS_OK) {
        return;
    }
    if (seen[leaf].r0_out) {
        expect(memcmp(seen[leaf].r0_msg, rec.msg, XS_MSG_LEN) == 0,
               "ONE LEAF SIGNED A MESSAGE OTHER THAN THE ONE IT GAVE ITS SALT BASE FOR");
    } else {
        /* The start that reserved this leaf lost power before it answered,
         * and the host guessed a counter. The salt in the signature gives the
         * base away, so from now on the leaf has given it for this message. */
        seen[leaf].r0_out = 1;
        memcpy(seen[leaf].r0_msg, rec.msg, XS_MSG_LEN);
    }
    any_out = 1;
    if (leaf > top) {
        top = leaf;
    }
    if (seen[leaf].sig_out) {
        expect(seen[leaf].sig_c == c, "ONE LEAF SIGNED WITH TWO SALTS");
    }
    seen[leaf].sig_out = 1;
    seen[leaf].sig_c = c;
    /* It is a signature of the message the leaf was reserved for, under
     * salt base + c, and it leads to the leaf's real public value. */
    xmss_salt_base(P, secret, param, leaf, seen[leaf].r0_msg, XS_MSG_LEN, r0);
    xmss_salt_add(r0, P->salt_len, c, salt);
    expect(memcmp(salt, ots, P->salt_len) == 0, "salt is not the base plus the counter");
    xmss_leaf(P, secret, param, leaf, real);
    expect(xmss_leaf_from_sig(P, param, leaf, ots, ots + P->salt_len, seen[leaf].r0_msg,
                              XS_MSG_LEN, from_sig) &&
               memcmp(from_sig, real, P->n) == 0,
           "ONE LEAF SIGNED TWO MESSAGES, or the signature is wrong");
}

static void life(int faults)
{
    static uint8_t ots[XMSS_MAX_SALT + XMSS_MAX_CHAINS * XMSS_MAX_N];
    uint8_t msgs[4][XS_MSG_LEN];
    /* volatile: read again after a longjmp */
    volatile int ops = 0;
    int i;

    /* The flash is not wiped: each life is a new key in the slot the last one
     * left, records and all. Only the very first life finds it blank. */
    memset(seen, 0, sizeof(seen));
    memset(&model, 0, sizeof(model));
    start_asked = 0;
    any_out = 0;
    top = 0;
    user_floor = 0;
    cuts_on = faults >= 1;

    fill(secret, sizeof(secret));
    xmss_derive_parameter(P, secret, param);
    key.p = P;
    key.secret = secret;
    key.param = param;
    fill(key.id, sizeof(key.id));
    for (i = 0; i < 4; i++) {
        fill(msgs[i], XS_MSG_LEN);
    }

    while (ops < 300) {
        uint8_t msg[XS_MSG_LEN], r0[XMSS_MAX_SALT];
        uint32_t leaf = 0, want_leaf = 0, c, pick;
        int got, want;

        ops = ops + 1;
        op_no = ops;
        if (setjmp(power_lost)) {
            /* Power came back. Nothing the cut operation was about to answer
             * has left the signer. */
            continue;
        }
        pick = below(100);
        if (pick < 6) {
            /* The user sets a start: a little above, far above, below, or the end. */
            uint32_t to = pick < 3   ? top + below(3)
                          : pick < 4 ? below(LEAVES + 2)
                          : pick < 5 ? top / 2
                                     : top + 1;
            start_asked = 1;
            got = xs_set_start(&key, to);
            if (got == XS_OK) {
                sets_ok++;
                both_copies_agree();
                if (to > user_floor) {
                    user_floor = to;
                }
            }
            if (!faults) {
                expect(same(got, model_set_start(to)), "set_start differs from the model");
            }
        } else if (pick < 50) {
            if (below(4) == 0) {
                fill(msg, XS_MSG_LEN); /* a message never seen */
            } else {
                memcpy(msg, msgs[below(4)], XS_MSG_LEN);
            }
            got = xs_start(&key, msg, &leaf, r0);
            if (got == XS_OK) {
                after_start(leaf, msg, r0);
            }
            if (!faults) {
                want = model_start(msg, &want_leaf);
                expect(same(got, want) && (got != XS_OK || leaf == want_leaf),
                       "start differs from the model");
            }
        } else if (pick < 97) {
            /* The host answers with a counter: the right one, another accepted
             * one, a wrong one, or one out of bound. */
            uint32_t kind = below(10);
            if (!any_out) {
                c = below(P->max_trials);
            } else if (kind < 6) {
                c = nth_accepted(top, seen[top].r0_msg, 0);
            } else if (kind < 8) {
                c = nth_accepted(top, seen[top].r0_msg, 1 + below(2));
            } else if (kind < 9) {
                c = below(P->max_trials);
            } else {
                c = P->max_trials + below(3);
            }
            memset(ots, 0, sizeof(ots));
            got = xs_finish(&key, c, &leaf, ots);
            if (got == XS_OK) {
                after_finish(leaf, c, ots);
            } else {
                size_t k;
                uint8_t any = 0;
                for (k = 0; k < sizeof(ots); k++) {
                    any |= ots[k];
                }
                expect(any == 0, "a refused finish left bytes in the output");
                if (got == XS_OTHER_SALT) {
                    refused_other_salt++;
                }
            }
            if (!faults) {
                want = model_finish(c, &want_leaf);
                expect(same(got, want) && (got != XS_OK || leaf == want_leaf),
                       "finish differs from the model");
            }
        } else if (faults >= 2 && memcmp(&flash[0], &flash[1], sizeof(xs_record_t)) == 0) {
            /* A page goes bad at rest. Only one at a time: the other copy is
             * all that is left until the signer repairs it. */
            fill((uint8_t *) &flash[below(2)], sizeof(xs_record_t));
            pages_lost++;
        }
    }
}

/* ---- a key without a record ------------------------------------------- */

/* A key that signs nothing is told which of two things happened: its slot
 * holds no record of it, so it was never told where to start, or a record
 * was there and is damaged. The second must not pass for the first: the
 * person would start a key that has signed at leaf 0 again. The lives above
 * take the two for one, so they are told apart here, with no randomness.
 * The flash is left blank, as the first life expects it. */

/* A load that gives no record says which of the two it is, and leaves nothing
 * in the record it was to fill: the app answers a host from it. */
static int no_record(int state)
{
    static const xs_record_t none = {0};
    xs_record_t rec;

    memset(&rec, 0xee, sizeof(rec));
    return xs_load(&key, &rec) == state && memcmp(&rec, &none, sizeof(rec)) == 0;
}

static void no_record_or_lost(void)
{
    xs_key_t other;
    xs_record_t rec, whole;
    size_t bit;
    int copy;

    memset(secret, 0x11, sizeof(secret));
    xmss_derive_parameter(P, secret, param);
    key.p = P;
    key.secret = secret;
    key.param = param;
    memset(key.id, 0x0a, sizeof(key.id));
    other = key;
    memset(other.id, 0x0b, sizeof(other.id));

    memset(flash, 0, sizeof(flash));
    expect(no_record(XS_NO_START), "a slot never written was not read as one");
    for (copy = 0; copy < 2; copy++) {
        /* One copy damaged: the other is the record, and the damage is repaired. */
        expect(xs_set_start(&key, 5) == XS_OK, "a start could not be set");
        memset(&flash[copy], 0xff, sizeof(xs_record_t));
        expect(xs_load(&key, &rec) == XS_OK && rec.next_leaf == 5 &&
                   memcmp(&flash[0], &flash[1], sizeof(xs_record_t)) == 0,
               "one damaged copy lost the record, or was not repaired");
        /* One bit is enough to damage a copy, whichever bit it is. With the
         * other copy erased, a record is lost: nothing says which leaves it
         * had spent. */
        whole = flash[copy];
        memset(&flash[1 - copy], 0, sizeof(xs_record_t));
        for (bit = 0; bit < 8 * sizeof(xs_record_t); bit++) {
            flash[copy] = whole;
            ((uint8_t *) &flash[copy])[bit / 8] ^= (uint8_t) (1u << (bit % 8));
            expect(no_record(XS_RECORD_LOST),
                   "a copy with one bit changed was believed, or passed for no record");
        }
        /* And one bit set is enough for a copy not to pass for one never written. */
        for (bit = 0; bit < 8 * sizeof(xs_record_t); bit++) {
            memset(&flash[copy], 0, sizeof(xs_record_t));
            ((uint8_t *) &flash[copy])[bit / 8] = (uint8_t) (1u << (bit % 8));
            expect(no_record(XS_RECORD_LOST),
                   "a copy with one bit set passed for one never written");
        }
    }
    memset(flash, 0xff, sizeof(flash));
    expect(no_record(XS_RECORD_LOST), "two damaged copies passed for no record");
    /* The record of another key, whole: the slot has changed hands, and this
     * key has no record. */
    memset(flash, 0, sizeof(flash));
    expect(xs_set_start(&other, 9) == XS_OK && xs_load(&other, &rec) == XS_OK && rec.next_leaf == 9,
           "another key could not be given a start");
    expect(no_record(XS_NO_START), "another key's record was not read as no record");

    memset(flash, 0, sizeof(flash));
    writes = 0;
}

int main(int argc, char **argv)
{
    long lives = argc > 1 ? atol(argv[1]) : 600;
    int k;

    no_record_or_lost();
    for (life_no = 0; life_no < lives; life_no++) {
        life((int) (life_no % 3));
    }
    printf("%ld lives: %ld starts, %ld of them repeats, %ld signatures, %ld second salts refused, "
           "%ld starts set\n",
           lives, starts_ok, retries, finishes_ok, refused_other_salt, sets_ok);
    printf("%ld flash writes, %ld cut (", writes, cuts);
    for (k = 0; k < CUT_KINDS; k++) {
        printf("%s%ld", k ? ", " : "", cut_by_kind[k]);
    }
    printf("), %ld pages lost at rest\n", pages_lost);
    printf("%ld checks, %ld failures\n", checks, failures);
    if (failures) {
        return 1;
    }
    /* A run in which nothing was cut, signed or refused has shown nothing. */
    if (cuts == 0 || pages_lost == 0 || finishes_ok == 0 || refused_other_salt == 0 ||
        retries == 0) {
        fprintf(stderr, "the run did not exercise what it is meant to\n");
        return 2;
    }
    return 0;
}
