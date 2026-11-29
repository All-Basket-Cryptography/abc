#pragma once

#include "../../../../../internal/providers/aes-modes/cpp/aes_modes.hpp"

namespace abc::aes128_siv {
using aes_modes::Bytes;
using aes_modes::View;

inline Bytes seal(View key, View context, View input) {
    return abc::aes_modes::seal(10, key, context, input);
}

inline std::optional<Bytes> open(View key, View context, View input) {
    return abc::aes_modes::open(10, key, context, input);
}
}
