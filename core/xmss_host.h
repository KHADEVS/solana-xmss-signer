/*
 * What the host computer does for the signing device: the salt search. It
 * needs no secret.
 */
#ifndef XMSS_HOST_H
#define XMSS_HOST_H

#include "xmss_core.h"

/* The first counter c < max_trials for which r0 + c is an accepted salt for
 * (leaf, msg). Returns 1 and c, or 0 if none is (the leaf is then spent). */
int xmss_search(const xmss_params_t *p, const uint8_t *param, uint32_t leaf, const uint8_t *msg,
                size_t msg_len, const uint8_t *r0, uint32_t *c);

#endif
