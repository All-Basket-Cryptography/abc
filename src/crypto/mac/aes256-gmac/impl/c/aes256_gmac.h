#ifndef ABC_AES256_GMAC_H
#define ABC_AES256_GMAC_H

#include "../../../../../internal/providers/aes-mode-extensions/c/aes_mode_extensions.h"

static inline abc_aes_mode_extensions_status abc_aes256_gmac_authenticate(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_output output, size_t *written)
{
    return abc_aes_mode_extensions_authenticate(21, key, nonce, aad, output, written);
}

static inline abc_aes_mode_extensions_status abc_aes256_gmac_verify(
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_input tag)
{
    return abc_aes_mode_extensions_verify(21, key, nonce, aad, tag);
}

#endif
