#include <stddef.h>
#include <string.h>

#include "xmss_signer.h"

/* Padding inside the record would be written to flash without being checked. */
typedef char xs_record_has_no_padding[(sizeof(xs_record_t) ==
                                       4 + 4 + 4 + 1 + 3 + XS_KEY_ID_LEN + XS_MSG_LEN + 4)
                                          ? 1
                                          : -1];

/* FNV-1a over everything before the check. It catches a write cut short, not
 * an attacker: whoever can write the flash already owns the key. */
static uint32_t check_of(const xs_record_t *rec)
{
    const uint8_t *b = (const uint8_t *) rec;
    uint32_t h = 2166136261u;
    size_t i;

    for (i = 0; i < offsetof(xs_record_t, check); i++) {
        h = (h ^ b[i]) * 16777619u;
    }
    return h;
}

static int is_blank(const xs_record_t *rec)
{
    const uint8_t *b = (const uint8_t *) rec;
    uint8_t any = 0;
    size_t i;

    for (i = 0; i < sizeof(*rec); i++) {
        any |= b[i];
    }
    return any == 0;
}

static int is_valid(const xs_record_t *rec)
{
    return rec->seq != 0 && rec->check == check_of(rec) && rec->status <= XS_SIGNED &&
           /* A reserved leaf is the one below next_leaf: there must be one. */
           (rec->status == XS_IDLE || rec->next_leaf != 0);
}

/*
 * The record is kept twice, and every change is written to both copies before
 * anything it allows leaves the signer. So between two changes both copies
 * hold the latest record, and losing either one, to a write cut short or to a
 * page gone bad, loses nothing. While a change is being written, the copy not
 * yet reached still holds the record before it, and nothing that the change
 * allows has left: falling back to it is safe.
 *
 * Reading repairs: if the copies differ, the latest is written over the other
 * before the caller goes on.
 */
int xs_load(const xs_key_t *key, xs_record_t *rec)
{
    xs_record_t copy[2];
    int damaged = 0;
    int best = -1;
    uint8_t i;

    memset(rec, 0, sizeof(*rec));
    for (i = 0; i < 2; i++) {
        xs_store_read(i, &copy[i]);
        if (is_valid(&copy[i])) {
            /* A valid record of another key is not ours: the slot has changed
             * hands, and this key starts as one that was never told where. */
            if (memcmp(copy[i].key_id, key->id, XS_KEY_ID_LEN) == 0 &&
                (best < 0 || copy[i].seq > copy[best].seq)) {
                best = i;
            }
        } else if (!is_blank(&copy[i])) {
            damaged = 1;
        }
    }
    if (best < 0) {
        /* A damaged copy and no valid one: a record existed and is gone. The
         * key must not pass for a new one. */
        return damaged ? XS_RECORD_LOST : XS_NO_START;
    }
    *rec = copy[best];
    if (memcmp(&copy[0], &copy[1], sizeof(xs_record_t)) != 0) {
        xs_store_write((uint8_t) (1 - best), rec);
    }
    return XS_OK;
}

/* Write `rec` as the new record, to both copies. Every caller has just read
 * the record, which left the two copies equal: while one is being written,
 * the other still holds the record before. */
static void store(const xs_key_t *key, xs_record_t *rec)
{
    xs_record_t copy;
    uint32_t seq = 0;
    uint8_t i;

    for (i = 0; i < 2; i++) {
        xs_store_read(i, &copy);
        if (is_valid(&copy) && copy.seq > seq) {
            seq = copy.seq;
        }
    }
    /* Above every record in storage, whichever key wrote it. */
    rec->seq = seq + 1;
    memset(rec->pad, 0, sizeof(rec->pad));
    memcpy(rec->key_id, key->id, XS_KEY_ID_LEN);
    rec->check = check_of(rec);
    xs_store_write(0, rec);
    xs_store_write(1, rec);
}

int xs_set_start(const xs_key_t *key, uint32_t leaf)
{
    xs_record_t rec;
    int loaded = xs_load(key, &rec);

    if (leaf > ((uint32_t) 1 << key->p->height)) {
        return XS_BAD_LEAF;
    }
    if (loaded == XS_OK &&
        (leaf < rec.next_leaf || (leaf == rec.next_leaf && rec.status == XS_IDLE))) {
        return XS_OK;
    }
    /* A start set at the next leaf itself still drops the reservation of the
     * leaf below: after a start at N, nothing below N comes out again. */
    memset(&rec, 0, sizeof(rec));
    rec.next_leaf = leaf;
    rec.status = XS_IDLE;
    store(key, &rec);
    return XS_OK;
}

int xs_start(const xs_key_t *key, const uint8_t msg[XS_MSG_LEN], uint32_t *leaf, uint8_t *r0)
{
    xs_record_t rec;
    int loaded = xs_load(key, &rec);

    if (loaded != XS_OK) {
        return loaded;
    }
    if (rec.status != XS_IDLE && memcmp(rec.msg, msg, XS_MSG_LEN) == 0) {
        /* The same message again: the same leaf, nothing to write. */
        *leaf = rec.next_leaf - 1;
    } else {
        if (rec.next_leaf >= ((uint32_t) 1 << key->p->height)) {
            return XS_EXHAUSTED;
        }
        *leaf = rec.next_leaf;
        rec.next_leaf = *leaf + 1;
        rec.status = XS_RESERVED;
        rec.c = 0;
        memcpy(rec.msg, msg, XS_MSG_LEN);
        /* The leaf belongs to this message before anything about it leaves. */
        store(key, &rec);
    }
    if (!xmss_salt_base(key->p, key->secret, key->param, *leaf, msg, XS_MSG_LEN, r0)) {
        return XS_NOT_RESERVED;
    }
    return XS_OK;
}

int xs_finish(const xs_key_t *key, uint32_t c, uint32_t *leaf, uint8_t *ots)
{
    const xmss_params_t *p = key->p;
    xs_record_t rec;
    uint8_t r0[XMSS_MAX_SALT];
    uint8_t x[XMSS_MAX_CHAINS];
    uint32_t e;
    uint8_t i;
    int loaded = xs_load(key, &rec);

    if (loaded != XS_OK) {
        return loaded;
    }
    if (rec.status == XS_IDLE) {
        return XS_NOT_RESERVED;
    }
    if (c >= p->max_trials) {
        return XS_OUT_OF_BOUND;
    }
    e = rec.next_leaf - 1;
    if (!xmss_salt_base(p, key->secret, key->param, e, rec.msg, XS_MSG_LEN, r0)) {
        return XS_NOT_RESERVED;
    }
    /* The salt goes straight to its place in the output; it is public. */
    xmss_salt_add(r0, p->salt_len, c, ots);
    if (!xmss_codeword(p, key->param, e, ots, rec.msg, XS_MSG_LEN, x)) {
        memset(ots, 0, p->salt_len);
        return XS_NOT_ACCEPTED;
    }
    if (rec.status == XS_SIGNED && rec.c != c) {
        memset(ots, 0, p->salt_len);
        return XS_OTHER_SALT;
    }
    if (rec.status == XS_RESERVED) {
        /* The counter first: from here on this leaf opens at this codeword
         * only, whatever happens next. */
        rec.status = XS_SIGNED;
        rec.c = c;
        store(key, &rec);
    }
    for (i = 0; i < p->chains; i++) {
        xmss_sign_element(p, key->secret, key->param, e, i, x[i],
                          ots + p->salt_len + (size_t) i * p->n);
    }
    *leaf = e;
    return XS_OK;
}
