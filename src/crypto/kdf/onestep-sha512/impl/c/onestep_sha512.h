#ifndef ABC_ONESTEP_SHA512_H
#define ABC_ONESTEP_SHA512_H

#include "../../../../../internal/providers/key-derivation/c/key_derivation.h"

/* Fills output with the derived keying material. */
static inline int abc_onestep_sha512_derive(abc_kdf_input secret, abc_kdf_input info, uint8_t *output, size_t output_len) {
    return abc_kdf_one_step(ABC_KDF_SHA512, secret, info, output, output_len);
}

#endif
