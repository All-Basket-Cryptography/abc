#ifndef ABC_AES128_GCM_PROFILE_H
#define ABC_AES128_GCM_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_aes128_gcm_seal(abc_ext_bytes key, abc_ext_bytes nonce, abc_ext_bytes aad,
    abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_seal(key, nonce, aad, input, output);
}

static inline abc_ext_status abc_aes128_gcm_open(abc_ext_bytes key, abc_ext_bytes nonce, abc_ext_bytes aad,
    abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_open(key, nonce, aad, input, output);
}

#endif
