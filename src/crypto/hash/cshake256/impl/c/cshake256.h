#ifndef ABC_CSHAKE256_H
#define ABC_CSHAKE256_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills output using the message, function name and customization string. */
static inline int abc_cshake256_digest(abc_sponge_input message, abc_sponge_input name, abc_sponge_input custom, uint8_t *output, size_t output_len) {
    return abc_sponge_cshake(256, message, name, custom, output, output_len);
}

#endif
