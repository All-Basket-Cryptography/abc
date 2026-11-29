#ifndef ABC_AES192_CBC_CS2_H
#define ABC_AES192_CBC_CS2_H

#include "../../../../../internal/providers/aes-mode-extensions/c/aes_mode_extensions.h"

static inline abc_aes_mode_extensions_status abc_aes192_cbc_cs2_seal(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_seal(14, key, iv, input, output, written);
}

static inline abc_aes_mode_extensions_status abc_aes192_cbc_cs2_open(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_open(14, key, iv, input, output, written);
}

#endif
