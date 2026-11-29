#ifndef ABC_AES128_OFB_H
#define ABC_AES128_OFB_H

#include "../../../../../internal/providers/aes-mode-extensions/c/aes_mode_extensions.h"

static inline abc_aes_mode_extensions_status abc_aes128_ofb_seal(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_seal(7, key, iv, input, output, written);
}

static inline abc_aes_mode_extensions_status abc_aes128_ofb_open(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_open(7, key, iv, input, output, written);
}

#endif
