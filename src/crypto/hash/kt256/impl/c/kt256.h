#ifndef ABC_KT256_H
#define ABC_KT256_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills positive-length output for the message and customization string. */
static inline int abc_kt256_digest(abc_sponge_input message, abc_sponge_input custom, uint8_t *output, size_t output_len) {
    return abc_sponge_kt(256, message, custom, output, output_len);
}

#endif
