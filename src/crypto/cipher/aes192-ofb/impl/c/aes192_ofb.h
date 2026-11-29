#ifndef ABC_AES192_OFB_H
#define ABC_AES192_OFB_H

#include "../../../../../internal/providers/aes-mode-extensions/c/aes_mode_extensions.h"

static inline abc_aes_mode_extensions_status abc_aes192_ofb_seal(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_seal(8, key, iv, input, output, written);
}

static inline abc_aes_mode_extensions_status abc_aes192_ofb_open(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_open(8, key, iv, input, output, written);
}

#endif
