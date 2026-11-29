#pragma once

#include "../../../../../internal/providers/interop/cpp/interop.hpp"

namespace abc::hotp_sha1 {
using interop::Bytes;
using interop::View;

inline Bytes generate(View key, std::uint64_t counter, std::size_t digits) {
    return abc::interop::run(13, key, {}, {}, counter, digits);
}
}
