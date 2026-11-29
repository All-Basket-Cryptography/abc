#ifndef ABC_PARALLELHASHXOF256_H
#define ABC_PARALLELHASHXOF256_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills output using the message, positive block size and customization string. */
static inline int abc_parallelhashxof256_digest(abc_sponge_input message, size_t block_size, abc_sponge_input custom, uint8_t *output, size_t output_len) {
    return abc_sponge_parallel_hash(256, 1, message, block_size, custom, output, output_len);
}

#endif
