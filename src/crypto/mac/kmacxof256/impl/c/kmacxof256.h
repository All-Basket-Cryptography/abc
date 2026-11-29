#ifndef ABC_KMACXOF256_H
#define ABC_KMACXOF256_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills output with a tag for the key, message and customization string. */
static inline int abc_kmacxof256_authenticate(abc_sponge_input key, abc_sponge_input message, abc_sponge_input custom, uint8_t *output, size_t output_len) {
    return abc_sponge_kmac(256, 1, key, message, custom, output, output_len);
}

#endif
