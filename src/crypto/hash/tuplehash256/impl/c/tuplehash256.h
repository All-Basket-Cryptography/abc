#ifndef ABC_TUPLEHASH256_H
#define ABC_TUPLEHASH256_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Fills output for the ordered tuple and customization string. */
static inline int abc_tuplehash256_digest(const abc_sponge_input *tuple, size_t tuple_len, abc_sponge_input custom, uint8_t *output, size_t output_len) {
    return abc_sponge_tuple_hash(256, 0, tuple, tuple_len, custom, output, output_len);
}

#endif
