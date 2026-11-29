#ifndef ABC_HMAC_SHA3_256_PROFILE_H
#define ABC_HMAC_SHA3_256_PROFILE_H

#include "../../../../../internal/providers/extended/c/extended.h"

static inline abc_ext_status abc_hmac_sha3_256_authenticate(abc_ext_bytes key, abc_ext_bytes input, abc_ext_output output) {
    return abc_ext_authenticate(ABC_EXT_HMAC_SHA3_256, key, input, output);
}

#endif
