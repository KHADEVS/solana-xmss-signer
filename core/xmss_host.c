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
