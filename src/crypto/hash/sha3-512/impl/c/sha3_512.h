#ifndef ABC_SHA3_512_PROFILE_H
#define ABC_SHA3_512_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_sha3_512_digest(abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_digest(ABC_EXT_SHA3_512, input, output);
}

#endif
