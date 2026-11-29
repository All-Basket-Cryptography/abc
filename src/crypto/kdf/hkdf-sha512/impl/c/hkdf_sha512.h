#ifndef ABC_HKDF_SHA512_PROFILE_H
#define ABC_HKDF_SHA512_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_hkdf_sha512_derive(abc_ext_bytes ikm, abc_ext_bytes salt, abc_ext_bytes info, abc_ext_output output) {
    return abc_ext_derive(ABC_EXT_HKDF_SHA512, ikm, salt, info, 0, output);
}

#endif
