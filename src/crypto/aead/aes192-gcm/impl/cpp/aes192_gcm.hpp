#ifndef ABC_AES192_GCM_PROFILE_HPP
#define ABC_AES192_GCM_PROFILE_HPP

#include "../../../../../internal/providers/aes-aead/cpp/aes_aead.hpp"

namespace abc::aes192_gcm {

using aes_aead::Bytes;
using aes_aead::View;

inline Bytes seal(View key, View nonce, View aad, View input) {
    return aes_aead::seal(aes_aead::Profile::aes192_gcm, key, nonce, aad, input);
}

inline std::optional<Bytes> open(View key, View nonce, View aad, View input) {
    return aes_aead::open(aes_aead::Profile::aes192_gcm, key, nonce, aad, input);
}

} // namespace abc::aes192_gcm

#endif
