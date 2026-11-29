#ifndef ABC_HMAC_SHA3_384_H
#define ABC_HMAC_SHA3_384_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_hmac_sha3_384_authenticate(abc_interop_input key, abc_interop_input input, abc_interop_output out) {
    return abc_interop_run(12, key, input, (abc_interop_input){NULL, 0}, 0, 0, out);
}

#endif
