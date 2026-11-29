#ifndef ABC_HOTP_SHA1_H
#define ABC_HOTP_SHA1_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_hotp_sha1_generate(abc_interop_input key, uint64_t counter, size_t digits, abc_interop_output out) {
    return abc_interop_run(13, key, (abc_interop_input){NULL, 0}, (abc_interop_input){NULL, 0}, counter, digits, out);
}

#endif
