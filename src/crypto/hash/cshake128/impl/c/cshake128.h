#ifndef ABC_CSHAKE128_H
#define ABC_CSHAKE128_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills output using the message, function name and customization string. */
static inline int abc_cshake128_digest(abc_sponge_input message, abc_sponge_input name, abc_sponge_input custom, uint8_t *output, size_t output_len) {
    return abc_sponge_cshake(128, message, name, custom, output, output_len);
}

#endif
