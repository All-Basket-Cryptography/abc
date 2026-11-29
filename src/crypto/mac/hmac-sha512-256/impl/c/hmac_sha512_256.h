#ifndef ABC_HMAC_SHA512_256_H
#define ABC_HMAC_SHA512_256_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_hmac_sha512_256_authenticate(abc_interop_input key, abc_interop_input input, abc_interop_output out) {
    return abc_interop_run(10, key, input, (abc_interop_input){NULL, 0}, 0, 0, out);
}

#endif
