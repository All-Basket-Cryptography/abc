#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::hkdf_sha3_512 {
using interop::Bytes;
using interop::View;

inline Bytes derive(View ikm, View salt, View info, std::size_t length) {
    return abc::interop::run(19, ikm, salt, info, 0, length);
}
}
