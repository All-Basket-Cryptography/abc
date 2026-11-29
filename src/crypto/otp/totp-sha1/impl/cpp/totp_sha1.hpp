#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::totp_sha1 {
using interop::Bytes;
using interop::View;

inline Bytes generate(View key, std::uint64_t unixSeconds, std::size_t digits) {
    return abc::interop::run(14, key, {}, {}, unixSeconds, digits);
}
}
