/*
 * XMSS Signer: a hardware signer for Solana's stateful post-quantum keys
 * (DKKW25 target-sum XMSS, as in Blueshift's Vector and in Anza's draft).
 *
 * A PROTOTYPE. Test keys only, never real funds.
 *
 * What the device holds, and nothing else does:
 *   - the secret: every chain start comes from the device seed;
 *   - the state: which leaf signs next, and what the last one was spent on,
 *     in flash, written before any signature byte exists.
 *
 * What the host does: it searches the salt. One salt in about 884,000 is
 * accepted by the current parameters, far too many tries for this chip, and
 * the search needs no secret. So the device reserves a leaf for the message
 * and gives a salt base R0; the host finds the counter c for which R0 + c is
 * accepted; the device checks it, records it, and opens the chains.
 *
 *   INS 0x01  VERSION                                -> major | minor | patch
 *   INS 0x10  KEY                                    -> ready (1), then if ready:
 *               scheme (1) | account BE32 | tree BE32 | record (1) | next leaf BE32 |
 *               status (1) | public key (root | P)
 *   INS 0x11  CREATE   scheme (1) | account BE32 | tree BE32      [approved on screen]
 *                                                    -> P
 *   INS 0x12  LEAF                                   -> leaves done BE32 | leaf [| root]
 *               One leaf of the key per call, in order; the last call builds
 *               the tree above and answers the root too. The key is not ready
 *               before that: a creation cut short starts over.
 *   INS 0x13  FIRST    leaf BE32                                  [approved on screen]
 *                                                    -> next leaf BE32
 *               Where the key starts. A key signs nothing before it is told,
 *               and its start only ever moves up: a start that is not above
 *               where the key stands changes nothing, and is not asked about.
 *   INS 0x14  NEXT     P1 = 0 to start, 1 to go on   -> leaves done BE32 [| public key]
 *               The public key of the tree after the slot's, of the same
 *               seed: the key an account can migrate to. One leaf a call,
 *               the last call answers the key. Nothing of it is written: it
 *               is kept until the app closes, and the tree is built again
 *               when the key is created for the slot.
 *   INS 0x20  START    32 bytes; P1 = 0 a message, 1 a Vector digest  [approved on screen]
 *                                                    -> leaf BE32 | R0
 *               Blind signing: the screen can show the 32 bytes and nothing of
 *               what they stand for. Refused until the user turns it on in
 *               the app's menu; the choice is kept in flash.
 *             START    P1 = 2 a Squads vote cast through Vector       [approved on screen]
 *               member | nonce | multisig | transaction BE64 | bump |
 *               0 approve, 1 reject | last slot BE64  -> leaf BE32 | R0
 *               The device builds the vote's transaction and hashes it
 *               itself (../core/squads_vote.h), so the screen says what is
 *               signed: which vote, in which multisig, on which transaction,
 *               until which slot. A vote that never expires is refused, and
 *               so is one at the key's last leaf.
 *             START    P1 = 3 a migration to the next key            [approved on screen]
 *               account | nonce | payer | last slot BE64  -> leaf BE32 | R0
 *               Vector's Migrate, and the Initialize that brings the key, in
 *               one transaction (../core/vector_migrate.h). The host does
 *               not say which key: it is the one NEXT worked out, so an
 *               account only ever moves to a key of this device. The screen
 *               says which account, to which tree, until which slot. One
 *               that never expires is refused; the key's last leaf may sign
 *               it, and is kept for it.
 *   INS 0x21  FINISH   c BE32                        -> signature length BE16
 *   INS 0x22  READ     P1 = chunk k                  -> bytes 250 k .. of the signature
 *               leaf BE32 | salt | elements | path: complete, as the verifier takes it.
 *
 * The scheme and the leaf record are the portable core (../core), the same
 * code the desktop tests run. This file is the device around it: seed, flash,
 * screen, commands.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "os.h"
#include "ux.h"
#include "cx.h"
#include "io.h"
#include "parser.h"
#include "glyphs.h"

#include "squads_vote.h"
#include "vector_migrate.h"
#include "xmss_core.h"
#include "xmss_profiles.h"
#include "xmss_signer.h"

#define CLA   0xE0
#define CHUNK 250

#define INS_VERSION 0x01
#define INS_KEY     0x10
#define INS_CREATE  0x11
#define INS_LEAF    0x12
#define INS_FIRST   0x13
#define INS_NEXT    0x14
#define INS_START   0x20
#define INS_FINISH  0x21
#define INS_READ    0x22

#define SW_OK           0x9000
#define SW_BAD_LEN      0x6700
#define SW_DENY         0x6985
#define SW_BAD_STATE    0x6986
#define SW_NOT_ACCEPTED 0x6A80
#define SW_OUT_OF_BOUND 0x6A84
#define SW_BAD_DATA     0x6A86
#define SW_NO_KEY       0x6A88
#define SW_NO_START     0x6A89
#define SW_RECORD_LOST  0x6A8A
#define SW_EXHAUSTED    0x6A8B
#define SW_NOT_RESERVED 0x6A8C
#define SW_OTHER_SALT   0x6A8D
#define SW_BAD_LEAF     0x6A8E
#define SW_NOT_APPROVED 0x6A8F
#define SW_NO_EXPIRY    0x6A90
#define SW_OTHER_SCHEME 0x6A91
#define SW_LAST_LEAF    0x6A92
#define SW_BLIND_OFF    0x6A93
#define SW_NO_NEXT      0x6A94
#define SW_BAD_P1       0x6B00
#define SW_BAD_INS      0x6D00
#define SW_BAD_CLA      0x6E00

/* The schemes a key can be of. */
#define SCHEME_BLUESHIFT_03 0
#define SCHEME_BLUESHIFT_04 1
#define SCHEME_ANZA_DRAFT   2

#define HARDENED 0x80000000u
/* Keys live at 44'/501'/account'/"XMSS"': Solana's coin type, on a branch no
 * Ed25519 wallet derives. */
#define BRANCH_XMSS 0x584D5353u

#define MODE_MESSAGE 0
#define MODE_VECTOR  1
#define MODE_VOTE    2
#define MODE_MIGRATE 3
/* What a key that signs 32 bytes signs for a Vector digest: SHA-256 of this, then the digest. */
static const char VECTOR_PREFIX[] = "vector:";

/* ---- flash ------------------------------------------------------------- */

/* Flash is written a page at a time, and a write cut by a power loss can
 * leave its whole page unreadable. So each thing written at a moment of its
 * own has pages to itself: the key, each copy of the leaf record, the tree,
 * the setting. */
#define FLASH_PAGE 512
#define TREE_HEIGHT 8
#define TREE_NODES ((1 << (TREE_HEIGHT + 1)) - 1)
#define TREE_PAGES ((TREE_NODES * XMSS_MAX_N + FLASH_PAGE - 1) / FLASH_PAGE)

#define KEY_READY 0x584B4559 /* "XKEY" */
#define BLIND_ON  0x424C4E44 /* "BLND": anything else is off, a blank flash too */

typedef struct {
    uint32_t magic; /* KEY_READY once the tree below is whole */
    uint32_t account;
    uint32_t tree;
    uint8_t scheme;
    uint8_t pad[3];
    uint8_t param[XMSS_MAX_PARAM];
    uint8_t root[XMSS_MAX_N];
    uint32_t check;
} key_info_t;

typedef struct {
    union {
        key_info_t key;
        uint8_t key_page[FLASH_PAGE];
    };
    union {
        xs_record_t record;
        uint8_t page[FLASH_PAGE];
    } copies[2];
    uint8_t tree[TREE_PAGES * FLASH_PAGE];
    union {
        uint32_t blind; /* BLIND_ON once the user allowed blind signing */
        uint8_t setting_page[FLASH_PAGE];
    };
} nv_t;

_Static_assert(sizeof(key_info_t) <= FLASH_PAGE, "the key on one page");
_Static_assert(sizeof(xs_record_t) <= FLASH_PAGE, "a copy of the record on one page");
_Static_assert(offsetof(nv_t, tree) == 3 * FLASH_PAGE, "the key, then the two copies");
_Static_assert(offsetof(nv_t, blind) == (3 + TREE_PAGES) * FLASH_PAGE, "the setting on its page");

const nv_t N_nv_real __attribute__((aligned(FLASH_PAGE)));
#define N_nv (*(volatile nv_t *) PIC(&N_nv_real))

/* The two copies of the leaf record, for the portable signer. */
void xs_store_read(uint8_t copy, xs_record_t *out)
{
    memcpy(out, (const void *) &N_nv.copies[copy].record, sizeof(*out));
}

void xs_store_write(uint8_t copy, const xs_record_t *in)
{
    nvm_write((void *) &N_nv.copies[copy].record, (void *) in, sizeof(*in));
}

/* Whether the user allowed signing what the screen cannot explain. */
static bool blind_allowed(void)
{
    return N_nv.blind == BLIND_ON;
}

/* ---- session ----------------------------------------------------------- */

#define SIG_MAX (4 + XMSS_MAX_SALT + XMSS_MAX_CHAINS * XMSS_MAX_N + 8 * XMSS_MAX_N)

static struct {
    /* a key being created */
    uint8_t creating;
    uint8_t new_scheme;
    uint32_t new_account;
    uint32_t new_tree;
    uint32_t leaves_done;
    uint8_t new_param[XMSS_MAX_PARAM];
    /* what the screen is asking about */
    uint32_t asked_leaf;
    uint8_t asked_msg[XS_MSG_LEN];
    /* the message approved for signing since the app was opened */
    uint8_t approved;
    uint8_t msg[XS_MSG_LEN];
    /* the signature */
    uint8_t ready;
    uint16_t out_len;
    uint8_t out[SIG_MAX];
    /* the key after the slot's: public, worked out a leaf at a time */
    uint8_t next_state;
    uint8_t next_scheme;
    uint32_t next_account;
    uint32_t next_tree;
    uint32_t next_done;
    uint8_t next_param[XMSS_MAX_PARAM];
    uint8_t next_stack[TREE_HEIGHT + 1][XMSS_MAX_N]; /* the last node of each level */
    uint8_t next_key[XMSS_MAX_N + XMSS_MAX_PARAM];   /* root | P */
} g;

#define NEXT_NONE  0
#define NEXT_BUSY  1
#define NEXT_READY 2

/* What the device was told to read, while it is asked about. */
static sv_vote_t g_vote;
static vm_migration_t g_migration;

/* ---- small things ------------------------------------------------------ */

static void be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

static uint32_t fnv1a(const void *data, size_t len)
{
    const uint8_t *b = (const uint8_t *) data;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h = (h ^ b[i]) * 16777619u;
    }
    return h;
}

static void hex(const uint8_t *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * len] = 0;
}

static const xmss_params_t *scheme_params(uint8_t scheme)
{
    switch (scheme) {
        case SCHEME_BLUESHIFT_03:
            return &XMSS_BLUESHIFT_03;
        case SCHEME_BLUESHIFT_04:
            return &XMSS_BLUESHIFT_04;
        case SCHEME_ANZA_DRAFT:
            return &XMSS_ANZA_DRAFT;
        default:
            return NULL;
    }
}

static const char *scheme_name(uint8_t scheme)
{
    switch (scheme) {
        case SCHEME_BLUESHIFT_03:
            return "Blueshift 0.3";
        case SCHEME_BLUESHIFT_04:
            return "Blueshift 0.4";
        default:
            return "Anza draft";
    }
}

static uint16_t sw_of(int result)
{
    switch (result) {
        case XS_OK:
            return SW_OK;
        case XS_NO_START:
            return SW_NO_START;
        case XS_RECORD_LOST:
            return SW_RECORD_LOST;
        case XS_EXHAUSTED:
            return SW_EXHAUSTED;
        case XS_NOT_RESERVED:
            return SW_NOT_RESERVED;
        case XS_OUT_OF_BOUND:
            return SW_OUT_OF_BOUND;
        case XS_NOT_ACCEPTED:
            return SW_NOT_ACCEPTED;
        case XS_OTHER_SALT:
            return SW_OTHER_SALT;
        default:
            return SW_BAD_LEAF;
    }
}

/* ---- the key ----------------------------------------------------------- */

/* The secret of (scheme, account, tree), from the device seed. The seed-derived
 * value is hashed with the scheme and the tree, so that no two keys share a
 * chain, and nothing else on the device shares anything with them. */
static void derive_secret(uint8_t scheme, uint32_t account, uint32_t tree, uint8_t secret[32])
{
    static const char TAG[] = "xmss-signer/seed/v1";
    unsigned int path[4] = {44 | HARDENED, 501 | HARDENED, account | HARDENED,
                            BRANCH_XMSS | HARDENED};
    uint8_t raw[64];
    uint8_t in[sizeof(TAG) - 1 + 32 + 1 + 4];

    if (os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10,
                                           CX_CURVE_Ed25519,
                                           path,
                                           4,
                                           raw,
                                           NULL,
                                           NULL,
                                           0) != CX_OK) {
        explicit_bzero(raw, sizeof(raw));
        THROW(0x6F02);
    }
    memcpy(in, TAG, sizeof(TAG) - 1);
    memcpy(in + sizeof(TAG) - 1, raw, 32);
    in[sizeof(TAG) - 1 + 32] = scheme;
    be32(in + sizeof(TAG) - 1 + 33, tree);
    cx_hash_sha256(in, sizeof(in), secret, 32);
    explicit_bzero(raw, sizeof(raw));
    explicit_bzero(in, sizeof(in));
}

/* The public parameter P of a key. Blueshift's derivation takes it from the
 * seed; where a scheme leaves it open, it is a hash of the secret. */
static void derive_param(const xmss_params_t *p, const uint8_t secret[32], uint8_t *param)
{
    static const char TAG[] = "xmss-signer/param/v1";
    uint8_t in[sizeof(TAG) - 1 + 32];
    uint8_t h[32];

    if (xmss_derive_parameter(p, secret, param)) {
        return;
    }
    memcpy(in, TAG, sizeof(TAG) - 1);
    memcpy(in + sizeof(TAG) - 1, secret, 32);
    cx_hash_sha256(in, sizeof(in), h, sizeof(h));
    memcpy(param, h, p->param_len);
    explicit_bzero(in, sizeof(in));
}

static bool key_read(key_info_t *info)
{
    memcpy(info, (const void *) &N_nv.key, sizeof(*info));
    return info->magic == KEY_READY && info->check == fnv1a(info, offsetof(key_info_t, check)) &&
           scheme_params(info->scheme) != NULL;
}

/* The key in the slot, ready to sign: its secret goes to `secret`, which the
 * caller wipes. */
static bool key_open(key_info_t *info, uint8_t secret[32], xs_key_t *key)
{
    if (!key_read(info)) {
        return false;
    }
    derive_secret(info->scheme, info->account, info->tree, secret);
    key->p = scheme_params(info->scheme);
    key->secret = secret;
    key->param = info->param;
    memcpy(key->id, info->root, XS_KEY_ID_LEN);
    return true;
}

static const uint8_t *tree_node(const xmss_params_t *p, size_t index)
{
    return (const uint8_t *) &N_nv.tree[index * p->n];
}

/* ---- screens ----------------------------------------------------------- */

static char g_blind[12];
static void blind_toggle(void);

UX_STEP_NOCB(ux_ready_step, pnn, {&C_logo, "XMSS Signer", "is ready"});
UX_STEP_NOCB(ux_note_step, bn, {"Prototype", "test keys only"});
/* Both buttons on this step turn the setting over. */
UX_STEP_CB(ux_blind_step, bn, blind_toggle(), {"Blind signing", g_blind});
UX_STEP_VALID(ux_exit_step, pb, os_sched_exit(-1), {&C_icon_dashboard_x, "Quit"});
UX_FLOW(ux_main_flow, &ux_ready_step, &ux_note_step, &ux_blind_step, &ux_exit_step, FLOW_LOOP);

static void blind_text(void)
{
    strlcpy(g_blind, blind_allowed() ? "Enabled" : "Disabled", sizeof(g_blind));
}

static void menu(void)
{
    if (G_ux.stack_count == 0) {
        ux_stack_push();
    }
    blind_text();
    ux_flow_init(0, ux_main_flow, NULL);
}

static void blind_toggle(void)
{
    uint32_t value = blind_allowed() ? 0 : BLIND_ON;

    nvm_write((void *) &N_nv.blind, &value, sizeof(value));
    blind_text();
    ux_flow_init(0, ux_main_flow, &ux_blind_step);
}

#define FIELDS 5
static char g_action[2][16];
static char g_title[FIELDS][16];
static char g_text[FIELDS][2 * XS_MSG_LEN + 1];
static void (*g_done)(bool approved);

_Static_assert(sizeof(g_text[0]) >= SV_BASE58_LEN, "an address fits a field");
_Static_assert(sizeof(g_text[0]) >= 5 + SV_DECIMAL_LEN, "a slot fits a field");
_Static_assert(XS_MSG_LEN == SV_DIGEST_LEN, "a key signs a digest");

static void choice(bool approved)
{
    void (*done)(bool) = g_done;
    g_done = NULL;
    if (done != NULL) {
        done(approved);
    }
    menu();
}

UX_STEP_NOCB(ux_review_step, pnn, {&C_icon_eye, g_action[0], g_action[1]});
UX_STEP_NOCB(ux_first_step, bnnn_paging, {.title = g_title[0], .text = g_text[0]});
UX_STEP_NOCB(ux_second_step, bnnn_paging, {.title = g_title[1], .text = g_text[1]});
UX_STEP_CB(ux_approve_step, pb, choice(true), {&C_icon_validate_14, "Approve"});
UX_STEP_CB(ux_reject_step, pb, choice(false), {&C_icon_crossmark, "Reject"});
UX_FLOW(ux_confirm_flow,
        &ux_review_step,
        &ux_first_step,
        &ux_second_step,
        &ux_approve_step,
        &ux_reject_step);

/* Ask on screen; `done` answers the command. */
static int ask(void (*done)(bool approved))
{
    g_done = done;
    ux_flow_init(0, ux_confirm_flow, NULL);
    return 0;
}

/* A vote has more to say, and its own two answers: "Approve" and "Reject"
 * are what the vote itself may be. A migration has its own too. */
static char g_sign[16];
UX_STEP_NOCB(ux_third_step, bnnn_paging, {.title = g_title[2], .text = g_text[2]});
UX_STEP_NOCB(ux_fourth_step, bnnn_paging, {.title = g_title[3], .text = g_text[3]});
UX_STEP_NOCB(ux_fifth_step, bnnn_paging, {.title = g_title[4], .text = g_text[4]});
UX_STEP_CB(ux_sign_step, pb, choice(true), {&C_icon_validate_14, g_sign});
UX_STEP_CB(ux_cancel_step, pb, choice(false), {&C_icon_crossmark, "Cancel"});
UX_FLOW(ux_vote_flow,
        &ux_review_step,
        &ux_first_step,
        &ux_second_step,
        &ux_third_step,
        &ux_fourth_step,
        &ux_fifth_step,
        &ux_sign_step,
        &ux_cancel_step);

UX_FLOW(ux_migrate_flow,
        &ux_review_step,
        &ux_first_step,
        &ux_second_step,
        &ux_third_step,
        &ux_fourth_step,
        &ux_sign_step,
        &ux_cancel_step);

/* A key created where the slot holds one: a third line names the key that
 * gives way. */
UX_FLOW(ux_replace_flow,
        &ux_review_step,
        &ux_first_step,
        &ux_second_step,
        &ux_third_step,
        &ux_approve_step,
        &ux_reject_step);

static int ask_replacing(void (*done)(bool approved))
{
    g_done = done;
    ux_flow_init(0, ux_replace_flow, NULL);
    return 0;
}

static int ask_vote(void (*done)(bool approved))
{
    g_done = done;
    strlcpy(g_sign, "Sign vote", sizeof(g_sign));
    ux_flow_init(0, ux_vote_flow, NULL);
    return 0;
}

static int ask_migration(void (*done)(bool approved))
{
    g_done = done;
    strlcpy(g_sign, "Sign migration", sizeof(g_sign));
    ux_flow_init(0, ux_migrate_flow, NULL);
    return 0;
}

/* ---- creating a key ---------------------------------------------------- */

static void create_approved(bool approved)
{
    key_info_t blank;
    const xmss_params_t *p = scheme_params(g.new_scheme);
    uint8_t secret[32];

    if (!approved) {
        io_send_sw(SW_DENY);
        return;
    }
    /* The slot holds no key from here until the new tree is whole. */
    memset(&blank, 0, sizeof(blank));
    nvm_write((void *) &N_nv.key, &blank, sizeof(blank));
    derive_secret(g.new_scheme, g.new_account, g.new_tree, secret);
    derive_param(p, secret, g.new_param);
    explicit_bzero(secret, sizeof(secret));
    g.creating = 1;
    g.leaves_done = 0;
    g.approved = 0;
    g.ready = 0;
    io_send_response_pointer(g.new_param, p->param_len, SW_OK);
}

static int create(const uint8_t *data)
{
    key_info_t held;
    uint8_t scheme = data[0];
    uint32_t account = rd32(data + 1);

    if (scheme_params(scheme) == NULL || (account & HARDENED) != 0 ||
        xmss_tree_nodes(scheme_params(scheme)) > TREE_NODES) {
        return io_send_sw(SW_BAD_DATA);
    }
    g.creating = 0;
    g.new_scheme = scheme;
    g.new_account = account;
    g.new_tree = rd32(data + 5);
    strlcpy(g_action[0], "Create", sizeof(g_action[0]));
    strlcpy(g_action[1], "XMSS key", sizeof(g_action[1]));
    strlcpy(g_title[0], "Scheme", sizeof(g_title[0]));
    strlcpy(g_text[0], scheme_name(scheme), sizeof(g_text[0]));
    strlcpy(g_title[1], "Account", sizeof(g_title[1]));
    snprintf(g_text[1], sizeof(g_text[1]), "%u, tree %u", (unsigned) account,
             (unsigned) g.new_tree);
    /* The slot holds one key and the record of one. The key in it gives way,
     * and would have to be told its first leaf again: the person is told
     * which key that is. */
    if (key_read(&held)) {
        strlcpy(g_title[2], "Replaces", sizeof(g_title[2]));
        snprintf(g_text[2], sizeof(g_text[2]), "%s, account %u, tree %u",
                 scheme_name(held.scheme), (unsigned) held.account, (unsigned) held.tree);
        return ask_replacing(create_approved);
    }
    return ask(create_approved);
}

/* The levels above the leaves, and the key made ready. */
static void create_finish(const xmss_params_t *p, uint8_t *root)
{
    key_info_t info;
    uint8_t left[XMSS_MAX_N], right[XMSS_MAX_N], node[XMSS_MAX_N];

    for (uint8_t level = 1; level <= p->height; level++) {
        size_t below = xmss_tree_level(p, (uint8_t) (level - 1));
        size_t here = xmss_tree_level(p, level);
        size_t count = (size_t) 1 << (p->height - level);
        for (size_t i = 0; i < count; i++) {
            memcpy(left, tree_node(p, below + 2 * i), p->n);
            memcpy(right, tree_node(p, below + 2 * i + 1), p->n);
            xmss_node(p, g.new_param, level, (uint32_t) i, left, right, node);
            nvm_write((void *) tree_node(p, here + i), node, p->n);
        }
    }
    memcpy(root, tree_node(p, xmss_tree_level(p, p->height)), p->n);

    memset(&info, 0, sizeof(info));
    info.magic = KEY_READY;
    info.account = g.new_account;
    info.tree = g.new_tree;
    info.scheme = g.new_scheme;
    memcpy(info.param, g.new_param, p->param_len);
    memcpy(info.root, root, p->n);
    info.check = fnv1a(&info, offsetof(key_info_t, check));
    nvm_write((void *) &N_nv.key, &info, sizeof(info));
    g.creating = 0;
}

static int create_leaf(void)
{
    const xmss_params_t *p = scheme_params(g.new_scheme);
    uint8_t secret[32];
    uint8_t out[4 + 2 * XMSS_MAX_N];
    size_t len;

    if (!g.creating) {
        return io_send_sw(SW_BAD_STATE);
    }
    derive_secret(g.new_scheme, g.new_account, g.new_tree, secret);
    xmss_leaf(p, secret, g.new_param, g.leaves_done, out + 4);
    explicit_bzero(secret, sizeof(secret));
    nvm_write((void *) tree_node(p, g.leaves_done), out + 4, p->n);
    g.leaves_done++;
    be32(out, g.leaves_done);
    len = 4 + p->n;
    if (g.leaves_done == ((uint32_t) 1 << p->height)) {
        create_finish(p, out + len);
        len += p->n;
    }
    return io_send_response_pointer(out, len, SW_OK);
}

/* ---- the key and its record, for the host ------------------------------ */

static int key_status(void)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    xs_record_t record;
    uint8_t out[1 + 1 + 4 + 4 + 1 + 4 + 1 + XMSS_MAX_N + XMSS_MAX_PARAM];
    size_t len = 0;
    int state;

    if (!key_open(&info, secret, &key)) {
        out[0] = 0;
        return io_send_response_pointer(out, 1, SW_OK);
    }
    explicit_bzero(secret, sizeof(secret));
    state = xs_load(&key, &record);
    out[len++] = 1;
    out[len++] = info.scheme;
    be32(out + len, info.account);
    len += 4;
    be32(out + len, info.tree);
    len += 4;
    out[len++] = (uint8_t) state;
    be32(out + len, record.next_leaf);
    len += 4;
    out[len++] = record.status;
    memcpy(out + len, info.root, key.p->n);
    len += key.p->n;
    memcpy(out + len, info.param, key.p->param_len);
    len += key.p->param_len;
    return io_send_response_pointer(out, len, SW_OK);
}

/* ---- the key after this one -------------------------------------------- */

/* Whether the key worked out is the one after the slot's. */
static bool next_is_for(const key_info_t *info)
{
    return g.next_scheme == info->scheme && g.next_account == info->account &&
           info->tree != UINT32_MAX && g.next_tree == info->tree + 1;
}

/* One leaf of the next key. Only the last node of each level is kept, and
 * of the whole tree only the root. */
static int next_leaf(uint8_t p1)
{
    key_info_t info;
    const xmss_params_t *p;
    uint8_t secret[32];
    uint8_t node[XMSS_MAX_N];
    uint8_t out[4 + XMSS_MAX_N + XMSS_MAX_PARAM];
    size_t len = 4;
    uint8_t level = 0;

    if (!key_read(&info)) {
        return io_send_sw(SW_NO_KEY);
    }
    p = scheme_params(info.scheme);
    if (p1 == 0) {
        if (info.tree == UINT32_MAX) {
            return io_send_sw(SW_BAD_DATA);
        }
        g.next_state = NEXT_BUSY;
        g.next_scheme = info.scheme;
        g.next_account = info.account;
        g.next_tree = info.tree + 1;
        g.next_done = 0;
        derive_secret(g.next_scheme, g.next_account, g.next_tree, secret);
        derive_param(p, secret, g.next_param);
    } else if (g.next_state != NEXT_BUSY || !next_is_for(&info)) {
        return io_send_sw(SW_BAD_STATE);
    } else {
        derive_secret(g.next_scheme, g.next_account, g.next_tree, secret);
    }
    xmss_leaf(p, secret, g.next_param, g.next_done, node);
    explicit_bzero(secret, sizeof(secret));
    /* A leaf closes every pair it is the right half of. */
    for (uint32_t index = g.next_done; index & 1; index >>= 1) {
        xmss_node(p, g.next_param, (uint8_t) (level + 1), index >> 1, g.next_stack[level], node,
                  node);
        level++;
    }
    memcpy(g.next_stack[level], node, p->n);
    g.next_done++;
    be32(out, g.next_done);
    if (g.next_done == ((uint32_t) 1 << p->height)) {
        memcpy(g.next_key, node, p->n);
        memcpy(g.next_key + p->n, g.next_param, p->param_len);
        g.next_state = NEXT_READY;
        memcpy(out + 4, g.next_key, xmss_pk_len(p));
        len += xmss_pk_len(p);
    }
    return io_send_response_pointer(out, len, SW_OK);
}

/* ---- where the key starts ---------------------------------------------- */

/* Where the key stands now. */
static int first_answer(const xs_key_t *key)
{
    xs_record_t record;
    uint8_t out[4];
    int state = xs_load(key, &record);

    if (state != XS_OK) {
        return io_send_sw(sw_of(state));
    }
    be32(out, record.next_leaf);
    return io_send_response_pointer(out, sizeof(out), SW_OK);
}

static void first_approved(bool approved)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    int result;

    if (!approved) {
        io_send_sw(SW_DENY);
        return;
    }
    if (!key_open(&info, secret, &key)) {
        io_send_sw(SW_NO_KEY);
        return;
    }
    explicit_bzero(secret, sizeof(secret));
    result = xs_set_start(&key, g.asked_leaf);
    g.approved = 0;
    g.ready = 0;
    if (result != XS_OK) {
        io_send_sw(sw_of(result));
        return;
    }
    first_answer(&key);
}

static int first(uint32_t leaf)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    xs_record_t record;
    const xmss_params_t *p;

    if (!key_open(&info, secret, &key)) {
        return io_send_sw(SW_NO_KEY);
    }
    explicit_bzero(secret, sizeof(secret));
    p = key.p;
    if (leaf > ((uint32_t) 1 << p->height)) {
        return io_send_sw(SW_BAD_LEAF);
    }
    /* The user is asked only about a start that changes something. */
    if (xs_load(&key, &record) == XS_OK &&
        (leaf < record.next_leaf || (leaf == record.next_leaf && record.status == XS_IDLE))) {
        return first_answer(&key);
    }
    g.asked_leaf = leaf;
    strlcpy(g_action[0], "Set the", sizeof(g_action[0]));
    strlcpy(g_action[1], "first leaf", sizeof(g_action[1]));
    strlcpy(g_title[0], "First leaf", sizeof(g_title[0]));
    snprintf(g_text[0], sizeof(g_text[0]), "%u of %u", (unsigned) leaf,
             (unsigned) (1u << p->height));
    if (leaf == 0) {
        /* No leaf is given up at 0. What the person answers for is the key's
         * past: one that has signed and starts at 0 signs at its leaves again. */
        strlcpy(g_title[1], "Only if", sizeof(g_title[1]));
        strlcpy(g_text[1], "this key has never signed", sizeof(g_text[1]));
    } else {
        strlcpy(g_title[1], "Leaves below", sizeof(g_title[1]));
        strlcpy(g_text[1], "will never sign", sizeof(g_text[1]));
    }
    return ask(first_approved);
}

/* ---- signing ----------------------------------------------------------- */

/* The leaf the record gives `msg`: the one reserved for it, or the next. */
static uint32_t leaf_for(const xs_record_t *record, const uint8_t msg[XS_MSG_LEN])
{
    if (record->status != XS_IDLE && memcmp(record->msg, msg, XS_MSG_LEN) == 0) {
        return record->next_leaf - 1;
    }
    return record->next_leaf;
}

static void start_approved(bool approved)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    xs_record_t record;
    uint8_t out[4 + XMSS_MAX_SALT];
    uint32_t leaf = 0;
    int result;

    g.approved = 0;
    g.ready = 0;
    if (!approved) {
        io_send_sw(SW_DENY);
        return;
    }
    if (!key_open(&info, secret, &key)) {
        io_send_sw(SW_NO_KEY);
        return;
    }
    /* Only at the leaf the screen showed. A vote names its leaf in what is
     * signed, so at another leaf its signature would be of no use. */
    if (xs_load(&key, &record) == XS_OK && leaf_for(&record, g.asked_msg) != g.asked_leaf) {
        explicit_bzero(secret, sizeof(secret));
        io_send_sw(SW_BAD_STATE);
        return;
    }
    /* The leaf is reserved for this message, in flash, before R0 is known to anyone. */
    result = xs_start(&key, g.asked_msg, &leaf, out + 4);
    explicit_bzero(secret, sizeof(secret));
    if (result != XS_OK) {
        io_send_sw(sw_of(result));
        return;
    }
    memcpy(g.msg, g.asked_msg, XS_MSG_LEN);
    g.approved = 1;
    be32(out, leaf);
    io_send_response_pointer(out, 4 + key.p->salt_len, SW_OK);
}

static int start(uint8_t mode, const uint8_t *data)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    xs_record_t record;
    uint32_t leaf;
    int state;

    if (!key_open(&info, secret, &key)) {
        return io_send_sw(SW_NO_KEY);
    }
    explicit_bzero(secret, sizeof(secret));
    if (mode == MODE_VECTOR) {
        uint8_t in[sizeof(VECTOR_PREFIX) - 1 + XS_MSG_LEN];
        memcpy(in, VECTOR_PREFIX, sizeof(VECTOR_PREFIX) - 1);
        memcpy(in + sizeof(VECTOR_PREFIX) - 1, data, XS_MSG_LEN);
        cx_hash_sha256(in, sizeof(in), g.asked_msg, XS_MSG_LEN);
    } else {
        memcpy(g.asked_msg, data, XS_MSG_LEN);
    }
    /* Nothing is asked of the user that the record would refuse anyway. */
    state = xs_load(&key, &record);
    if (state != XS_OK) {
        return io_send_sw(sw_of(state));
    }
    if (record.status != XS_IDLE && memcmp(record.msg, g.asked_msg, XS_MSG_LEN) == 0) {
        leaf = record.next_leaf - 1;
    } else if (record.next_leaf >= ((uint32_t) 1 << key.p->height)) {
        return io_send_sw(SW_EXHAUSTED);
    } else {
        leaf = record.next_leaf;
    }
    /* The screen can show these 32 bytes and nothing of what they stand
     * for: only if the user allowed that. */
    if (!blind_allowed()) {
        return io_send_sw(SW_BLIND_OFF);
    }
    g.asked_leaf = leaf;
    strlcpy(g_action[0], "Sign with", sizeof(g_action[0]));
    strlcpy(g_action[1], "XMSS key", sizeof(g_action[1]));
    strlcpy(g_title[0], mode == MODE_VECTOR ? "Vector digest" : "Message", sizeof(g_title[0]));
    hex(data, XS_MSG_LEN, g_text[0]);
    strlcpy(g_title[1], "Leaf", sizeof(g_title[1]));
    snprintf(g_text[1], sizeof(g_text[1]), "%u of %u", (unsigned) leaf,
             (unsigned) (1u << key.p->height));
    return ask(start_approved);
}

/* What the key signs for the vote or the migration read, with a signature
 * at `leaf`. */
static void message_at(uint8_t mode, uint32_t leaf, uint8_t msg[XS_MSG_LEN])
{
    uint8_t digest[SV_DIGEST_LEN];

    if (mode == MODE_VOTE) {
        sv_digest(&g_vote, leaf, digest);
        sv_signed(digest, msg);
    } else {
        vm_digest(&g_migration, g.next_key, leaf, digest);
        vm_signed(digest, msg);
    }
}

/* The leaf for what was read, and its message in g.asked_msg. The
 * transaction names the leaf that signs it, so the same request is another
 * message at each leaf. Asked again, it is the message its leaf was
 * reserved for; anything else takes the next leaf. */
static uint16_t leaf_of(uint8_t mode, const xs_key_t *key, const xs_record_t *record,
                        uint32_t *leaf)
{
    *leaf = record->next_leaf;
    if (record->status != XS_IDLE) {
        message_at(mode, record->next_leaf - 1, g.asked_msg);
        *leaf = leaf_for(record, g.asked_msg);
    }
    if (*leaf == record->next_leaf) {
        if (*leaf >= ((uint32_t) 1 << key->p->height)) {
            return SW_EXHAUSTED;
        }
        /* The last leaf is the key's way out: Vector's Migrate to another
         * key. A vote signed with it would leave the account no leaf to
         * leave with. */
        if (mode == MODE_VOTE && *leaf + 1 == ((uint32_t) 1 << key->p->height)) {
            return SW_LAST_LEAF;
        }
        message_at(mode, *leaf, g.asked_msg);
    }
    return SW_OK;
}

/* A Squads vote: the device builds what it signs from what the vote is. */
static int start_vote(const uint8_t *data, size_t len)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    xs_record_t record;
    uint32_t leaf;
    uint16_t sw;
    int state;

    if (!key_open(&info, secret, &key)) {
        return io_send_sw(SW_NO_KEY);
    }
    explicit_bzero(secret, sizeof(secret));
    /* The transaction names one verifier and the length of its signatures:
     * a key of another scheme cannot cast it. */
    if (info.scheme != SCHEME_BLUESHIFT_03 || xmss_sig_len(key.p) != SV_SIGNATURE_LEN) {
        return io_send_sw(SW_OTHER_SCHEME);
    }
    switch (sv_read(data, len, &g_vote)) {
        case SV_OK:
            break;
        case SV_NO_EXPIRY:
            return io_send_sw(SW_NO_EXPIRY);
        default:
            return io_send_sw(SW_BAD_DATA);
    }
    state = xs_load(&key, &record);
    if (state != XS_OK) {
        return io_send_sw(sw_of(state));
    }
    sw = leaf_of(MODE_VOTE, &key, &record, &leaf);
    if (sw != SW_OK) {
        return io_send_sw(sw);
    }
    g.asked_leaf = leaf;
    strlcpy(g_action[0], "Review", sizeof(g_action[0]));
    strlcpy(g_action[1], "Squads vote", sizeof(g_action[1]));
    strlcpy(g_title[0], "Vote", sizeof(g_title[0]));
    strlcpy(g_text[0], g_vote.reject ? "Reject" : "Approve", sizeof(g_text[0]));
    strlcpy(g_title[1], "Multisig", sizeof(g_title[1]));
    sv_base58(g_vote.multisig, g_text[1]);
    strlcpy(g_title[2], "Transaction", sizeof(g_title[2]));
    g_text[2][0] = '#';
    sv_decimal(g_vote.index, g_text[2] + 1);
    strlcpy(g_title[3], "Valid until", sizeof(g_title[3]));
    strlcpy(g_text[3], "slot ", sizeof(g_text[3]));
    sv_decimal(g_vote.valid_until, g_text[3] + 5);
    strlcpy(g_title[4], "Leaf", sizeof(g_title[4]));
    snprintf(g_text[4], sizeof(g_text[4]), "%u of %u", (unsigned) leaf,
             (unsigned) (1u << key.p->height));
    return ask_vote(start_approved);
}

/* A migration to the key after this one: the device builds what it signs,
 * and names the key itself. */
static int start_migrate(const uint8_t *data, size_t len)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    xs_record_t record;
    uint32_t leaf;
    uint16_t sw;
    int state;

    if (!key_open(&info, secret, &key)) {
        return io_send_sw(SW_NO_KEY);
    }
    explicit_bzero(secret, sizeof(secret));
    /* The transaction names one verifier, for the key that signs and for
     * the new one, and the lengths of its signatures and keys. */
    if (info.scheme != SCHEME_BLUESHIFT_03 || xmss_sig_len(key.p) != VM_SIGNATURE_LEN ||
        xmss_pk_len(key.p) != VM_PUBLIC_KEY_LEN) {
        return io_send_sw(SW_OTHER_SCHEME);
    }
    switch (vm_read(data, len, &g_migration)) {
        case VM_OK:
            break;
        case VM_NO_EXPIRY:
            return io_send_sw(SW_NO_EXPIRY);
        default:
            return io_send_sw(SW_BAD_DATA);
    }
    /* Only to the key this device worked out since the app was opened. */
    if (g.next_state != NEXT_READY || !next_is_for(&info)) {
        return io_send_sw(SW_NO_NEXT);
    }
    state = xs_load(&key, &record);
    if (state != XS_OK) {
        return io_send_sw(sw_of(state));
    }
    sw = leaf_of(MODE_MIGRATE, &key, &record, &leaf);
    if (sw != SW_OK) {
        return io_send_sw(sw);
    }
    g.asked_leaf = leaf;
    strlcpy(g_action[0], "Review", sizeof(g_action[0]));
    strlcpy(g_action[1], "Key migration", sizeof(g_action[1]));
    strlcpy(g_title[0], "Account", sizeof(g_title[0]));
    sv_base58(g_migration.account, g_text[0]);
    strlcpy(g_title[1], "New key", sizeof(g_title[1]));
    snprintf(g_text[1], sizeof(g_text[1]), "This device, tree %u", (unsigned) g.next_tree);
    strlcpy(g_title[2], "Valid until", sizeof(g_title[2]));
    strlcpy(g_text[2], "slot ", sizeof(g_text[2]));
    sv_decimal(g_migration.valid_until, g_text[2] + 5);
    strlcpy(g_title[3], "Leaf", sizeof(g_title[3]));
    snprintf(g_text[3], sizeof(g_text[3]), "%u of %u%s", (unsigned) leaf,
             (unsigned) (1u << key.p->height),
             leaf + 1 == ((uint32_t) 1 << key.p->height) ? ", the last" : "");
    return ask_migration(start_approved);
}

static int finish(uint32_t c)
{
    key_info_t info;
    uint8_t secret[32];
    xs_key_t key;
    xs_record_t record;
    const xmss_params_t *p;
    uint32_t leaf = 0;
    uint8_t answer[2];
    uint8_t *path;
    int result;

    g.ready = 0;
    if (!key_open(&info, secret, &key)) {
        return io_send_sw(SW_NO_KEY);
    }
    p = key.p;
    /* Only the message approved on screen since the app was opened: after a
     * restart, the user is asked again. */
    result = xs_load(&key, &record);
    if (result != XS_OK || !g.approved || record.status == XS_IDLE ||
        memcmp(record.msg, g.msg, XS_MSG_LEN) != 0) {
        explicit_bzero(secret, sizeof(secret));
        return io_send_sw(result != XS_OK ? sw_of(result) : SW_NOT_APPROVED);
    }
    result = xs_finish(&key, c, &leaf, g.out + 4);
    explicit_bzero(secret, sizeof(secret));
    if (result != XS_OK) {
        explicit_bzero(g.out, sizeof(g.out));
        return io_send_sw(sw_of(result));
    }
    be32(g.out, leaf);
    path = g.out + 4 + p->salt_len + xmss_elements_len(p);
    for (uint8_t level = 0; level < p->height; level++) {
        size_t sibling = ((size_t) leaf >> level) ^ 1;
        memcpy(path + (size_t) level * p->n, tree_node(p, xmss_tree_level(p, level) + sibling),
               p->n);
    }
    g.out_len = (uint16_t) xmss_sig_len(p);
    g.ready = 1;
    answer[0] = (uint8_t) (g.out_len >> 8);
    answer[1] = (uint8_t) g.out_len;
    return io_send_response_pointer(answer, sizeof(answer), SW_OK);
}

/* ---- commands ---------------------------------------------------------- */

static int dispatch(const command_t *cmd)
{
    if (cmd->cla != CLA) {
        return io_send_sw(SW_BAD_CLA);
    }
    if (g_done != NULL) {
        /* A question is on the screen: it is answered there first. The SDK
         * this was built with already turns such a command away (0x6901)
         * before it gets here; the rule is kept here all the same. */
        return io_send_sw(SW_BAD_STATE);
    }
    switch (cmd->ins) {
        case INS_VERSION: {
            uint8_t version[3] = {MAJOR_VERSION, MINOR_VERSION, PATCH_VERSION};
            return io_send_response_pointer(version, sizeof(version), SW_OK);
        }
        case INS_KEY:
            return key_status();
        case INS_CREATE:
            if (cmd->lc != 9 || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            return create(cmd->data);
        case INS_LEAF:
            return create_leaf();
        case INS_FIRST:
            if (cmd->lc != 4 || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            return first(rd32(cmd->data));
        case INS_NEXT:
            if (cmd->p1 > 1) {
                return io_send_sw(SW_BAD_P1);
            }
            return next_leaf(cmd->p1);
        case INS_START:
            if (cmd->p1 == MODE_VOTE) {
                if (cmd->lc != SV_WIRE_LEN || cmd->data == NULL) {
                    return io_send_sw(SW_BAD_LEN);
                }
                return start_vote(cmd->data, cmd->lc);
            }
            if (cmd->p1 == MODE_MIGRATE) {
                if (cmd->lc != VM_WIRE_LEN || cmd->data == NULL) {
                    return io_send_sw(SW_BAD_LEN);
                }
                return start_migrate(cmd->data, cmd->lc);
            }
            if (cmd->lc != XS_MSG_LEN || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            if (cmd->p1 > MODE_VECTOR) {
                return io_send_sw(SW_BAD_P1);
            }
            return start(cmd->p1, cmd->data);
        case INS_FINISH:
            if (cmd->lc != 4 || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            return finish(rd32(cmd->data));
        case INS_READ: {
            size_t at = (size_t) cmd->p1 * CHUNK;
            if (!g.ready || at >= g.out_len) {
                return io_send_sw(SW_BAD_STATE);
            }
            size_t k = g.out_len - at < CHUNK ? g.out_len - at : CHUNK;
            return io_send_response_pointer(g.out + at, k, SW_OK);
        }
        default:
            return io_send_sw(SW_BAD_INS);
    }
}

/* The command loop, adapted from Ledger's app-btec: (c) 2020 Ledger SAS, Apache License 2.0 (../../NOTICE). */
void app_main(void)
{
    int input_len = 0;
    command_t cmd;

    io_init();
    menu();

    for (;;) {
        BEGIN_TRY {
            TRY {
                memset(&cmd, 0, sizeof(cmd));
                if ((input_len = io_recv_command()) < 0) {
                    CLOSE_TRY;
                    return;
                }
                if (!apdu_parser(&cmd, G_io_apdu_buffer, input_len)) {
                    io_send_sw(SW_BAD_LEN);
                    CLOSE_TRY;
                    continue;
                }
                if (dispatch(&cmd) < 0) {
                    CLOSE_TRY;
                    return;
                }
            }
            CATCH(EXCEPTION_IO_RESET) {
                THROW(EXCEPTION_IO_RESET);
            }
            CATCH_OTHER(e) {
                io_send_sw(e);
            }
            FINALLY {
            }
            END_TRY;
        }
    }
}
