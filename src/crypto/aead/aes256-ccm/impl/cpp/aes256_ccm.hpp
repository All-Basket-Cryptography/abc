#ifndef ABC_AES256_CCM_PROFILE_HPP
#define ABC_AES256_CCM_PROFILE_HPP

#include "../../../../../internal/providers/aes-aead/cpp/aes_aead.hpp"

namespace abc::aes256_ccm {

using aes_aead::Bytes;
using aes_aead::View;

inline Bytes seal(View key, View nonce, View aad, View input) {
    return aes_aead::seal(aes_aead::Profile::aes256_ccm, key, nonce, aad, input);
}

inline std::optional<Bytes> open(View key, View nonce, View aad, View input) {
    return aes_aead::open(aes_aead::Profile::aes256_ccm, key, nonce, aad, input);
}

} // namespace abc::aes256_ccm

#endif
