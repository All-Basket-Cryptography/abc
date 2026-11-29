#ifndef ABC_ASCON_XOF128_H
#define ABC_ASCON_XOF128_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills positive-length output for the message. */
static inline int abc_ascon_xof128_digest(abc_sponge_input message, uint8_t *output, size_t output_len) {
    return abc_sponge_ascon_xof(message, output, output_len);
}

#endif
