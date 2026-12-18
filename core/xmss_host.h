/*
 * What the host computer does around the signing device. Nothing here needs
 * a secret: the salt search and the Merkle tree work on public values only.
 */
#ifndef XMSS_HOST_H
#define XMSS_HOST_H

#include "xmss_core.h"

/* The first counter c < max_trials for which r0 + c is an accepted salt for
 * (leaf, msg). Returns 1 and c, or 0 if none is (the leaf is then spent). */
int xmss_search(const xmss_params_t *p, const uint8_t *param, uint32_t leaf, const uint8_t *msg,
                size_t msg_len, const uint8_t *r0, uint32_t *c);

/* Number of nodes of the whole tree: 2^(h+1) - 1. */
size_t xmss_tree_nodes(const xmss_params_t *p);

/* Where level `level` starts in a level-major node array (leaves first,
 * root last), counted in nodes. */
size_t xmss_tree_level(const xmss_params_t *p, uint8_t level);

/* Fill the levels above the leaves. `nodes` holds xmss_tree_nodes(p) * n
 * bytes; its first 2^h nodes are the leaves, already written. */
void xmss_tree_build(const xmss_params_t *p, const uint8_t *param, uint8_t *nodes);

/* The authentication path of `leaf`: h siblings, level 0 first. */
void xmss_tree_path(const xmss_params_t *p, const uint8_t *nodes, uint32_t leaf, uint8_t *path);

#endif
