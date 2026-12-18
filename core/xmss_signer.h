/*
 * The signer's state: which leaf signs next, and what the last leaf was
 * spent on. This is the part a stateful scheme lives or dies by, so it is
 * kept apart from the device code and runs anywhere: the tests drive it on a
 * desktop against a simulated flash that loses power in the middle of writes.
 *
 * What it guarantees, whatever the host sends and whenever power is lost:
 *
 *   1. A leaf opens its chains for at most one (message, salt) pair, ever.
 *   2. A leaf gives out its salt base for at most one message.
 *   3. The next leaf never goes down.
 *
 * How a signature is made:
 *
 *   xs_start(message)  reserves the next leaf for the message in flash, then
 *                      returns the leaf and the salt base R0.
 *   (host)             searches the counter c for which R0 + c is accepted.
 *   xs_finish(c)       checks the salt, writes c to flash, and only then
 *                      opens the chains.
 *
 * Asking again for the same message gives the same leaf, the same R0 and the
 * same signature: a lost answer costs nothing. Another message takes a new
 * leaf. Another c at a signed leaf is refused.
 *
 * A key whose record is blank has not been told where to start: it signs
 * nothing until xs_set_start. A fresh key starts at 0; a key restored from
 * its seed must start above every leaf it may ever have signed, and only the
 * person holding the device can know that. The device must ask them.
 */
#ifndef XMSS_SIGNER_H
#define XMSS_SIGNER_H

#include "xmss_core.h"

#define XS_MSG_LEN 32   /* a signed message is a 32-byte digest */
#define XS_KEY_ID_LEN 8 /* names the key a record belongs to */

#define XS_IDLE 0     /* no leaf is reserved */
#define XS_RESERVED 1 /* leaf next_leaf - 1 is reserved for msg */
#define XS_SIGNED 2   /* and it is signed with counter c */

/* One copy of the record, as stored. A copy never written is all zeros. */
typedef struct {
    uint32_t seq;       /* 0: never written; the higher of two valid copies is the record */
    uint32_t next_leaf; /* every leaf below is spent */
    uint32_t c;
    uint8_t status;
    uint8_t pad[3];
    uint8_t key_id[XS_KEY_ID_LEN];
    uint8_t msg[XS_MSG_LEN];
    uint32_t check;
} xs_record_t;

/* ---- provided by the platform ------------------------------------------
 * Two copies, each where a write of the other cannot damage it (on a Ledger:
 * a flash page of its own). A write must be durable when it returns. Every
 * change of the record is written to both, so that the loss of one copy at
 * any moment, to a write cut short or to a page gone bad, loses nothing. */
void xs_store_read(uint8_t copy, xs_record_t *out);
void xs_store_write(uint8_t copy, const xs_record_t *in);

/* ---- results ----------------------------------------------------------- */
#define XS_OK 0
#define XS_NO_START 1      /* the key has not been told where to start */
#define XS_RECORD_LOST 2   /* a copy is damaged and none is valid: start must be set again */
#define XS_EXHAUSTED 3     /* every leaf is spent */
#define XS_NOT_RESERVED 4  /* finish without a start */
#define XS_OUT_OF_BOUND 5  /* c is not below max_trials */
#define XS_NOT_ACCEPTED 6  /* R0 + c is not an accepted salt */
#define XS_OTHER_SALT 7    /* the leaf is already signed with another c */
#define XS_BAD_LEAF 8      /* a start leaf outside the tree */

/* A key as the signer sees it. `secret` and `param` are as in xmss_core.h. */
typedef struct {
    const xmss_params_t *p;
    const uint8_t *secret;
    const uint8_t *param;
    uint8_t id[XS_KEY_ID_LEN];
} xs_key_t;

/* The record of `key`: XS_OK and the record, XS_NO_START, or XS_RECORD_LOST. */
int xs_load(const xs_key_t *key, xs_record_t *rec);

/* Set where the key starts, or move it up. Never moves down: a leaf below
 * the next one changes nothing. Once it returns XS_OK, no leaf below `leaf`
 * signs or gives a salt base again, not even for a message it was reserved
 * for. `leaf` may be 2^h: nothing is left.
 * The caller must have had the person at the device approve it. */
int xs_set_start(const xs_key_t *key, uint32_t leaf);

/* Reserve a leaf for `msg` and return it with its salt base. */
int xs_start(const xs_key_t *key, const uint8_t msg[XS_MSG_LEN], uint32_t *leaf, uint8_t *r0);

/* Sign the reserved leaf with salt R0 + c. On XS_OK, `ots` holds the
 * one-time signature, salt || elements (salt_len + chains * n bytes), and
 * `leaf` the leaf it is at. On any other result `ots` holds nothing. */
int xs_finish(const xs_key_t *key, uint32_t c, uint32_t *leaf, uint8_t *ots);

#endif
