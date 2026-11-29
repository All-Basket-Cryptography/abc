#ifndef ABC_SHA512_224_PROFILE_H
#define ABC_SHA512_224_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_sha512_224_digest(abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_digest(ABC_EXT_SHA512_224, input, output);
}

#endif
