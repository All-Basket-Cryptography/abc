#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::pbkdf2_hmac_sha1 {
using interop::Bytes;
using interop::View;

inline Bytes derive(View password, View salt, std::uint32_t iterations, std::size_t length) {
    return abc::interop::run(17, password, salt, {}, iterations, length);
}
}
