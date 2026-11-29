#ifndef ABC_SHAKE128_PROFILE_H
#define ABC_SHAKE128_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_shake128_digest(abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_digest(ABC_EXT_SHAKE128, input, output);
}

#endif
