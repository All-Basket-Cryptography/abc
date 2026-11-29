#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::sha1 {
using interop::Bytes;
using interop::View;

inline Bytes digest(View input) {
    return abc::interop::run(1, {}, input, {}, 0, 0);
}
}
