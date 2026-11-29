#ifndef ABC_XCHACHA20_POLY1305_PROFILE_HPP
#define ABC_XCHACHA20_POLY1305_PROFILE_HPP

#include "../../../../../internal/providers/xchacha/cpp/xchacha.hpp"

namespace abc::xchacha20_poly1305 {

using xchacha::Bytes;
using xchacha::View;

inline Bytes seal(View key, View nonce, View aad, View input) {
    return xchacha::seal(key, nonce, aad, input);
}

inline std::optional<Bytes> open(View key, View nonce, View aad, View input) {
    return xchacha::open(key, nonce, aad, input);
}

} // namespace abc::xchacha20_poly1305

#endif
