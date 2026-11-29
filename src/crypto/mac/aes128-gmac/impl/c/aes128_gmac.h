#ifndef ABC_AES128_GMAC_H
#define ABC_AES128_GMAC_H

#include "../../../../../internal/providers/aes-mode-extensions/c/aes_mode_extensions.h"

static inline abc_aes_mode_extensions_status abc_aes128_gmac_authenticate(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_authenticate(19, key, nonce, aad, output, written);
}

static inline abc_aes_mode_extensions_status abc_aes128_gmac_verify(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_input tag)
{
    return abc_aes_mode_extensions_verify(19, key, nonce, aad, tag);
}

#endif
