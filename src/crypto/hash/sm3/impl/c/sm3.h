#ifndef ABC_SM3_H
#define ABC_SM3_H

#include "../../../../../internal/providers/interop/c/interop.h"

static inline abc_interop_status abc_sm3_digest(abc_interop_input input, abc_interop_output out) {
    return abc_interop_run(2, (abc_interop_input){NULL, 0}, input, (abc_interop_input){NULL, 0}, 0, 0, out);
}

#endif
