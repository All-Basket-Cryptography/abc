#ifndef ABC_PBKDF2_SHA384_PROFILE_H
#define ABC_PBKDF2_SHA384_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_pbkdf2_hmac_sha384_derive(abc_ext_bytes password, abc_ext_bytes salt, size_t iterations, abc_ext_output output) {
    const abc_ext_bytes empty = {NULL, 0};
    return abc_ext_derive(ABC_EXT_PBKDF2_SHA384, password, salt, empty, iterations, output);
}

#endif
