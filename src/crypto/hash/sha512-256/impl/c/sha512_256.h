#ifndef ABC_SHA512_256_PROFILE_H
#define ABC_SHA512_256_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_sha512_256_digest(abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_digest(ABC_EXT_SHA512_256, input, output);
}

#endif
