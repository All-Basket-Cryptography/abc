#ifndef ABC_HMAC_SM3_H
#define ABC_HMAC_SM3_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_hmac_sm3_authenticate(abc_interop_input key, abc_interop_input input, abc_interop_output out) {
    return abc_interop_run(6, key, input, (abc_interop_input){NULL, 0}, 0, 0, out);
}

#endif
