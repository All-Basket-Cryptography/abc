#ifndef ABC_AES256_CMAC_H
#define ABC_AES256_CMAC_H

#include "../../../../../internal/providers/aes-modes/c/aes_modes.h"

static inline abc_aes_modes_status abc_aes256_cmac_authenticate(
    abc_aes_modes_input key, abc_aes_modes_input input,
    abc_aes_modes_output output, size_t *written) {
    return abc_aes_modes_seal(9, key, (abc_aes_modes_input){NULL, 0}, input, output, written);
}

#endif
