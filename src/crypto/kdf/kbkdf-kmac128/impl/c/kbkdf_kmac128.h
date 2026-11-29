#ifndef ABC_KBKDF_KMAC128_H
#define ABC_KBKDF_KMAC128_H

#include "../../../../../internal/providers/key-derivation/c/key_derivation.h"

/* Fills output with the derived keying material. */
static inline int abc_kbkdf_kmac128_derive(abc_kdf_input key, abc_kdf_input label, abc_kdf_input context, uint8_t *output, size_t output_len) {
    return abc_kdf_kmac(128, key, label, context, output, output_len);
}

#endif
