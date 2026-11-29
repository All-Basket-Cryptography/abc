#pragma once

#include "../../../../../internal/providers/aes-mode-extensions/cpp/aes_mode_extensions.hpp"

namespace abc::aes128_gmac {
using aes_mode_extensions::Bytes;
using aes_mode_extensions::View;

inline Bytes authenticate(View key, View nonce, View aad)
{
    return abc::aes_mode_extensions::authenticate(19, key, nonce, aad);
}

inline bool verify(View key, View nonce, View aad, View tag)
{
    return abc::aes_mode_extensions::verify(19, key, nonce, aad, tag);
}
}
