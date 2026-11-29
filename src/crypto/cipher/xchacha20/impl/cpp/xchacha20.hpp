#ifndef ABC_XCHACHA20_PROFILE_HPP
#define ABC_XCHACHA20_PROFILE_HPP

#include "../../../../../internal/providers/xchacha/cpp/xchacha.hpp"

namespace abc::xchacha20 {

using xchacha::Bytes;
using xchacha::View;

inline Bytes xor_stream(View key, View nonce, std::uint32_t counter, View input) {
    return xchacha::xor_stream(key, nonce, counter, input);
}

} // namespace abc::xchacha20

#endif
