#ifndef ABC_EXTENDED_CRYPTO_CPP_HPP
#define ABC_EXTENDED_CRYPTO_CPP_HPP

#include "../c/extended.h"
#include <array>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace abc::extended {

enum class Profile : int {
    sha224 = ABC_EXT_SHA224,
    sha384 = ABC_EXT_SHA384,
    sha512_224 = ABC_EXT_SHA512_224,
    sha512_256 = ABC_EXT_SHA512_256,
    sha3_224 = ABC_EXT_SHA3_224,
    sha3_384 = ABC_EXT_SHA3_384,
    sha3_512 = ABC_EXT_SHA3_512,
    shake128 = ABC_EXT_SHAKE128,
    blake2s = ABC_EXT_BLAKE2S,
    hmac_sha384 = ABC_EXT_HMAC_SHA384,
    hmac_sha512 = ABC_EXT_HMAC_SHA512,
    hmac_sha3_256 = ABC_EXT_HMAC_SHA3_256,
    hmac_sha3_512 = ABC_EXT_HMAC_SHA3_512,
    hkdf_sha384 = ABC_EXT_HKDF_SHA384,
    hkdf_sha512 = ABC_EXT_HKDF_SHA512,
    pbkdf2_hmac_sha384 = ABC_EXT_PBKDF2_SHA384,
    pbkdf2_hmac_sha512 = ABC_EXT_PBKDF2_SHA512,
    aes128 = ABC_EXT_AES128,
    aes192 = ABC_EXT_AES192,
    aes128_gcm = ABC_EXT_AES128_GCM
};

using Byte = unsigned char;
using View = std::span<const Byte>;
using Bytes = std::vector<Byte>;
using Block = std::array<Byte, ABC_EXT_AES_BLOCK_SIZE>;

std::optional<Profile> find_profile(std::string_view name);
std::string_view provider();

// Lengths are in bytes. Invalid parameters throw std::invalid_argument.
// Provider and allocation errors propagate. SHAKE may produce zero bytes.
Bytes digest(Profile profile, View input, std::size_t length);
Bytes authenticate(Profile profile, View key, View input);
Bytes derive(Profile profile, View secret, View salt, View info, std::size_t iterations, std::size_t length);
Block encrypt(Profile profile, View key, View input);
Block decrypt(Profile profile, View key, View input);

// Seal appends a 16-byte tag. Provide a unique 12-byte nonce per key.
// Open returns std::nullopt on an authentication failure.
Bytes seal(View key, View nonce, View aad, View plaintext);
std::optional<Bytes> open(View key, View nonce, View aad, View ciphertext_and_tag);

}
#endif
