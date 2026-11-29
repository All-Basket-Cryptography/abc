#ifndef ABC_AES128_PROFILE_H
#define ABC_AES128_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_aes128_encrypt(abc_ext_bytes key, abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_block(ABC_EXT_AES128, key, input, 0, output);
}

static inline abc_ext_status abc_aes128_decrypt(abc_ext_bytes key, abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_block(ABC_EXT_AES128, key, input, 1, output);
}

#endif
