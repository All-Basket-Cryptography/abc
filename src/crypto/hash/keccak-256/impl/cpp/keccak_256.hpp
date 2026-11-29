#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::keccak_256 {
using interop::Bytes;
using interop::View;

inline Bytes digest(View input) {
    return abc::interop::run(4, {}, input, {}, 0, 0);
}
}
