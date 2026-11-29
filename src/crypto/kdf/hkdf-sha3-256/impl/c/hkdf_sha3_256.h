#ifndef ABC_HKDF_SHA3_256_H
#define ABC_HKDF_SHA3_256_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_hkdf_sha3_256_derive(abc_interop_input ikm, abc_interop_input salt, abc_interop_input info, abc_interop_output out) {
    return abc_interop_run(18, ikm, salt, info, 0, out.len, out);
}

#endif
