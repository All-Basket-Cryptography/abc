#ifndef ABC_ONESTEP_SHA384_H
#define ABC_ONESTEP_SHA384_H

#include "../../../../../internal/providers/key-derivation/c/key_derivation.h"

/* Fills output with the derived keying material. */
static inline int abc_onestep_sha384_derive(abc_kdf_input secret, abc_kdf_input info, uint8_t *output, size_t output_len) {
    return abc_kdf_one_step(ABC_KDF_SHA384, secret, info, output, output_len);
}

#endif
