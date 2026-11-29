#ifndef ABC_AES192_GCM_PROFILE_H
#define ABC_AES192_GCM_PROFILE_H

#include "../../../../../internal/providers/aes-aead/c/aes_aead.h"

static inline abc_aes_aead_status abc_aes192_gcm_seal(abc_aes_aead_input key, abc_aes_aead_input nonce, abc_aes_aead_input aad,
    abc_aes_aead_input input, abc_aes_aead_output output) {
    return abc_aes_aead_seal(ABC_AES192_GCM, key, nonce, aad, input, output);
}

static inline abc_aes_aead_status abc_aes192_gcm_open(abc_aes_aead_input key, abc_aes_aead_input nonce, abc_aes_aead_input aad,
    abc_aes_aead_input input, abc_aes_aead_output output) {
    return abc_aes_aead_open(ABC_AES192_GCM, key, nonce, aad, input, output);
}

#endif
