#ifndef ABC_KBKDF_CTR_HMAC_SHA3_256_H
#define ABC_KBKDF_CTR_HMAC_SHA3_256_H

#include "../../../../../internal/providers/key-derivation/c/key_derivation.h"

/* Fills output with the derived keying material. */
static inline int abc_kbkdf_ctr_hmac_sha3_256_derive(abc_kdf_input key, abc_kdf_input fixed_info, uint8_t *output, size_t output_len) {
    return abc_kdf_counter_hmac(ABC_KDF_SHA3256, key, fixed_info, output, output_len);
}

#endif
