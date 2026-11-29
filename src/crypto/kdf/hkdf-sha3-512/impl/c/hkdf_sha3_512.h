#ifndef ABC_HKDF_SHA3_512_H
#define ABC_HKDF_SHA3_512_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_hkdf_sha3_512_derive(abc_interop_input ikm, abc_interop_input salt, abc_interop_input info, abc_interop_output out) {
    return abc_interop_run(19, ikm, salt, info, 0, out.len, out);
}

#endif
