#ifndef ABC_ONESTEP_HMAC_SHA256_H
#define ABC_ONESTEP_HMAC_SHA256_H

#include "../../../../../internal/providers/key-derivation/c/key_derivation.h"

/* Fills output with the derived keying material. */
static inline int abc_onestep_hmac_sha256_derive(abc_kdf_input secret, abc_kdf_input info, abc_kdf_input salt, uint8_t *output, size_t output_len) {
    return abc_kdf_one_step_hmac(ABC_KDF_SHA256, secret, info, salt, output, output_len);
}

#endif
