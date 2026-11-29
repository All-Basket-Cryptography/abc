#ifndef ABC_AES192_CBC_CS3_H
#define ABC_AES192_CBC_CS3_H

#include "../../../../../internal/providers/aes-mode-extensions/c/aes_mode_extensions.h"

static inline abc_aes_mode_extensions_status abc_aes192_cbc_cs3_seal(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_seal(17, key, iv, input, output, written);
}

static inline abc_aes_mode_extensions_status abc_aes192_cbc_cs3_open(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_open(17, key, iv, input, output, written);
}

#endif
