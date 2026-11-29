#ifndef ABC_SHA3_384_PROFILE_H
#define ABC_SHA3_384_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_sha3_384_digest(abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_digest(ABC_EXT_SHA3_384, input, output);
}

#endif
