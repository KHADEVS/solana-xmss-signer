#include <string.h>

#include "xmss_host.h"

int xmss_search(const xmss_params_t *p, const uint8_t *param, uint32_t leaf, const uint8_t *msg,
                size_t msg_len, const uint8_t *r0, uint32_t *c)
{
    uint8_t salt[XMSS_MAX_SALT];
    uint8_t x[XMSS_MAX_CHAINS];
    uint32_t i;

    for (i = 0; i < p->max_trials; i++) {
        xmss_salt_add(r0, p->salt_len, i, salt);
        if (xmss_codeword(p, param, leaf, salt, msg, msg_len, x)) {
            *c = i;
            return 1;
        }
    }
    return 0;
}

size_t xmss_tree_nodes(const xmss_params_t *p)
{
    return ((size_t) 2 << p->height) - 1;
}

size_t xmss_tree_level(const xmss_params_t *p, uint8_t level)
{
    return ((size_t) 2 << p->height) - ((size_t) 2 << (p->height - level));
}

void xmss_tree_build(const xmss_params_t *p, const uint8_t *param, uint8_t *nodes)
{
    uint8_t level;

    for (level = 1; level <= p->height; level++) {
        size_t below = xmss_tree_level(p, (uint8_t) (level - 1));
        size_t here = xmss_tree_level(p, level);
        size_t count = (size_t) 1 << (p->height - level);
        size_t i;

        for (i = 0; i < count; i++) {
            xmss_node(p, param, level, (uint32_t) i, nodes + (below + 2 * i) * p->n,
                      nodes + (below + 2 * i + 1) * p->n, nodes + (here + i) * p->n);
        }
    }
}

void xmss_tree_path(const xmss_params_t *p, const uint8_t *nodes, uint32_t leaf, uint8_t *path)
{
    uint8_t level;

    for (level = 0; level < p->height; level++) {
        size_t sibling = ((size_t) leaf >> level) ^ 1;
        memcpy(path + (size_t) level * p->n, nodes + (xmss_tree_level(p, level) + sibling) * p->n,
               p->n);
    }
}
