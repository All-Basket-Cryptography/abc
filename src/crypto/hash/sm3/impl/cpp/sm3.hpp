#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::sm3 {
using interop::Bytes;
using interop::View;

inline Bytes digest(View input) {
    return abc::interop::run(2, {}, input, {}, 0, 0);
}
}
