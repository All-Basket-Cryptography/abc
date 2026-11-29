#ifndef ABC_AES_AEAD_CPP_HPP
#define ABC_AES_AEAD_CPP_HPP

#include "../c/aes_aead.h"
#include <optional>
#include <span>
#include <vector>

namespace abc::aes_aead {

enum class Profile : int {
    aes192_gcm = ABC_AES192_GCM,
    aes128_ccm = ABC_AES128_CCM,
    aes192_ccm = ABC_AES192_CCM,
    aes256_ccm = ABC_AES256_CCM,
};

using Bytes = std::vector<unsigned char>;
using View = std::span<const unsigned char>;

// Use a unique 12-byte nonce per key. Seal appends the 16-byte tag.
// Open returns std::nullopt on authentication failure.
Bytes seal(Profile profile, View key, View nonce, View aad, View plaintext);
std::optional<Bytes> open(Profile profile, View key, View nonce, View aad, View packet);
}

#endif
