#pragma once

#include "../../../../../internal/providers/aes-mode-extensions/cpp/aes_mode_extensions.hpp"

namespace abc::aes192_cbc_cs2 {
using aes_mode_extensions::Bytes;
using aes_mode_extensions::View;

inline Bytes seal(View key, View iv, View input)
{
    return abc::aes_mode_extensions::seal(14, key, iv, input);
}

inline Bytes open(View key, View iv, View input)
{
    return abc::aes_mode_extensions::open(14, key, iv, input);
}
}
