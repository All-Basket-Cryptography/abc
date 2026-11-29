#ifndef ABC_BLAKE2S_PROFILE_H
#define ABC_BLAKE2S_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_blake2s_digest(abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_digest(ABC_EXT_BLAKE2S, input, output);
}

#endif
