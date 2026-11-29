#ifndef ABC_AES192_KWP_H
#define ABC_AES192_KWP_H

#include "../../../../../internal/providers/aes-modes/c/aes_modes.h"

static inline abc_aes_modes_status abc_aes192_kwp_seal(
    abc_aes_modes_input key, abc_aes_modes_input context, abc_aes_modes_input input,
    abc_aes_modes_output output, size_t *written) {
    return abc_aes_modes_seal(17, key, context, input, output, written);
}

static inline abc_aes_modes_status abc_aes192_kwp_open(
    abc_aes_modes_input key, abc_aes_modes_input context, abc_aes_modes_input input,
    abc_aes_modes_output output, size_t *written) {
    return abc_aes_modes_open(17, key, context, input, output, written);
}

#endif
