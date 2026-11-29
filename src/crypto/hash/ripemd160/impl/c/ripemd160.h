#ifndef ABC_RIPEMD160_H
#define ABC_RIPEMD160_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_ripemd160_digest(abc_interop_input input, abc_interop_output out) {
    return abc_interop_run(3, (abc_interop_input){NULL, 0}, input, (abc_interop_input){NULL, 0}, 0, 0, out);
}

#endif
