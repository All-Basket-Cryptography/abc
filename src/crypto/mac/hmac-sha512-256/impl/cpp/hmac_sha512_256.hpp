#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::hmac_sha512_256 {
using interop::Bytes;
using interop::View;

inline Bytes authenticate(View key, View input) {
    return abc::interop::run(10, key, input, {}, 0, 0);
}
}
