#pragma once

#include "../../../../../internal/providers/aes-modes/cpp/aes_modes.hpp"

namespace abc::aes192_siv {
using aes_modes::Bytes;
using aes_modes::View;

inline Bytes seal(View key, View context, View input) {
    return abc::aes_modes::seal(11, key, context, input);
}

inline std::optional<Bytes> open(View key, View context, View input) {
    return abc::aes_modes::open(11, key, context, input);
}
}
