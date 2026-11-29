#ifndef ABC_PBKDF2_HMAC_SHA1_H
#define ABC_PBKDF2_HMAC_SHA1_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_pbkdf2_hmac_sha1_derive(abc_interop_input password, abc_interop_input salt, uint32_t iterations, abc_interop_output out) {
    return abc_interop_run(17, password, salt, (abc_interop_input){NULL, 0}, iterations, out.len, out);
}

#endif
