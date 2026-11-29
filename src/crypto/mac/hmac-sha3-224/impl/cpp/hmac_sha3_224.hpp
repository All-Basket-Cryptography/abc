#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::hmac_sha3_224 {
using interop::Bytes;
using interop::View;

inline Bytes authenticate(View key, View input) {
    return abc::interop::run(11, key, input, {}, 0, 0);
}
}
