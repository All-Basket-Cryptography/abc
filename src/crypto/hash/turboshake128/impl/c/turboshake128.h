#ifndef ABC_TURBOSHAKE128_H
#define ABC_TURBOSHAKE128_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills positive-length output using a domain byte in 1 through 127. */
static inline int abc_turboshake128_digest(abc_sponge_input message, uint8_t domain, uint8_t *output, size_t output_len) {
    return abc_sponge_turbo_shake(128, message, domain, output, output_len);
}

#endif
