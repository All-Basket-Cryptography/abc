#ifndef ABC_AES128_GCM_PROFILE_HPP
#define ABC_AES128_GCM_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::aes128_gcm {

using extended::Bytes;
using extended::View;

inline Bytes seal(View key, View nonce, View aad, View input) {
    return extended::seal(key, nonce, aad, input);
}

inline std::optional<Bytes> open(View key, View nonce, View aad, View input) {
    return extended::open(key, nonce, aad, input);
}

} // namespace abc::aes128_gcm

#endif
