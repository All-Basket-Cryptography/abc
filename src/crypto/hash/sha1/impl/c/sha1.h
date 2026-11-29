#ifndef ABC_SHA1_H
#define ABC_SHA1_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_sha1_digest(abc_interop_input input, abc_interop_output out) {
    return abc_interop_run(1, (abc_interop_input){NULL, 0}, input, (abc_interop_input){NULL, 0}, 0, 0, out);
}

#endif
