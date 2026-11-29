#ifndef ABC_HKDF_SM3_H
#define ABC_HKDF_SM3_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_hkdf_sm3_derive(abc_interop_input ikm, abc_interop_input salt, abc_interop_input info, abc_interop_output out) {
    return abc_interop_run(20, ikm, salt, info, 0, out.len, out);
}

#endif
