#ifndef ABC_AES256_SIV_H
#define ABC_AES256_SIV_H

#include "../../../../../internal/providers/aes-modes/c/aes_modes.h"

static inline abc_aes_modes_status abc_aes256_siv_seal(
    abc_aes_modes_input key, abc_aes_modes_input context, abc_aes_modes_input input,
    abc_aes_modes_output output, size_t *written) {
    return abc_aes_modes_seal(12, key, context, input, output, written);
}

static inline abc_aes_modes_status abc_aes256_siv_open(
    abc_aes_modes_input key, abc_aes_modes_input context, abc_aes_modes_input input,
    abc_aes_modes_output output, size_t *written) {
    return abc_aes_modes_open(12, key, context, input, output, written);
}

#endif
