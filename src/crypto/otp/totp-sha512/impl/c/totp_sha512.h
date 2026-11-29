#ifndef ABC_TOTP_SHA512_H
#define ABC_TOTP_SHA512_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_totp_sha512_generate(abc_interop_input key, uint64_t unixSeconds, size_t digits, abc_interop_output out) {
    return abc_interop_run(16, key, (abc_interop_input){NULL, 0}, (abc_interop_input){NULL, 0}, unixSeconds, digits, out);
}

#endif
