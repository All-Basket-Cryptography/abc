#pragma once

#include "../../../../../internal/providers/aes-modes/cpp/aes_modes.hpp"

namespace abc::aes256_cmac {
using aes_modes::Bytes;
using aes_modes::View;

inline Bytes authenticate(View key, View input) {
    return abc::aes_modes::seal(9, key, {}, input);
}
}
