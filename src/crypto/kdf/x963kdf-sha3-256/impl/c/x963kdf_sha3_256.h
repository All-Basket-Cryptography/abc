#ifndef ABC_X963KDF_SHA3_256_H
#define ABC_X963KDF_SHA3_256_H

#include "../../../../../internal/providers/key-derivation/c/key_derivation.h"

/* Fills output with the derived keying material. */
static inline int abc_x963kdf_sha3_256_derive(abc_kdf_input secret, abc_kdf_input shared_info, uint8_t *output, size_t output_len) {
    return abc_kdf_x963(ABC_KDF_SHA3256, secret, shared_info, output, output_len);
}

#endif
