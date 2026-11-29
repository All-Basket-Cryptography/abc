#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::ripemd160 {
using interop::Bytes;
using interop::View;

inline Bytes digest(View input) {
    return abc::interop::run(3, {}, input, {}, 0, 0);
}
}
