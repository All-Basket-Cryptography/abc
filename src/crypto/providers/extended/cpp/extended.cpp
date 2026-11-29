#include "extended.hpp"

#include <openssl/evp.h>
#include <stdexcept>
#include <string>

namespace abc::extended {
namespace {

abc_ext_bytes borrow(View bytes) {
    return {bytes.data(), bytes.size()};
}

abc_ext_output borrow(std::span<Byte> bytes) {
    return {bytes.data(), bytes.size()};
}

abc_ext_profile native(Profile profile) {
    return static_cast<abc_ext_profile>(profile);
}

void require(bool condition) {
    if (!condition) {
        throw std::invalid_argument("ABC extended cryptography: unsupported parameters");
    }
}

void check(abc_ext_status status) {
    if (status == ABC_EXT_INVALID) {
        require(false);
    }
    if (status != ABC_EXT_OK) {
        throw std::runtime_error("ABC extended cryptography: provider operation failed");
    }
}

std::size_t digest_size(Profile profile) {
    switch (profile) {
        case Profile::sha224:
        case Profile::sha512_224:
        case Profile::sha3_224:
            return 28;
        case Profile::sha512_256:
        case Profile::blake2s:
            return 32;
        case Profile::sha384:
        case Profile::sha3_384:
            return 48;
        case Profile::sha3_512:
            return 64;
        default:
            return 0;
    }
}

std::size_t mac_size(Profile profile) {
    switch (profile) {
        case Profile::hmac_sha3_256:
            return 32;
        case Profile::hmac_sha384:
            return 48;
        case Profile::hmac_sha512:
        case Profile::hmac_sha3_512:
            return 64;
        default:
            return 0;
    }
}

void gcm_parameters(View key, View nonce, View aad, std::size_t payload_length) {
    require(key.size() == 16 && nonce.size() == ABC_EXT_GCM_NONCE_SIZE
            && aad.size() <= INT_MAX && payload_length <= INT_MAX - EVP_MAX_BLOCK_LENGTH);
}

Block block(Profile profile, View key, View input, bool inverse) {
    require(profile == Profile::aes128 || profile == Profile::aes192);
    Block result{};
    check(abc_ext_block(native(profile), borrow(key), borrow(input), inverse, borrow(std::span<Byte>(result))));
    return result;
}

}

std::optional<Profile> find_profile(std::string_view name) {
    if (name.find('\0') != name.npos) {
        return std::nullopt;
    }
    const std::string terminated(name);
    auto id = abc_ext_lookup(terminated.c_str());
    if (id == ABC_EXT_PROFILE_COUNT) {
        return std::nullopt;
    }
    return static_cast<Profile>(id);
}

std::string_view provider() {
    return abc_ext_provider();
}

Bytes digest(Profile profile, View input, std::size_t length) {
    const auto expected = digest_size(profile);
    require(profile == Profile::shake128 || (expected != 0 && expected == length));
    Bytes result(length);
    check(abc_ext_digest(native(profile), borrow(input), borrow(std::span<Byte>(result))));
    return result;
}

Bytes authenticate(Profile profile, View key, View input) {
    const auto length = mac_size(profile);
    require(length != 0);
    Bytes result(length);
    check(abc_ext_authenticate(native(profile), borrow(key), borrow(input), borrow(std::span<Byte>(result))));
    return result;
}

Bytes derive(Profile profile, View secret, View salt, View info, std::size_t iterations, std::size_t length) {
    if (profile == Profile::hkdf_sha384 || profile == Profile::hkdf_sha512) {
        require(iterations == 0 && length <= (profile == Profile::hkdf_sha384 ? 255u * 48 : 255u * 64));
    } else {
        require(profile == Profile::pbkdf2_hmac_sha384 || profile == Profile::pbkdf2_hmac_sha512);
        require(iterations > 0 && iterations <= INT_MAX && length > 0 && length <= ABC_EXT_MAX_PBKDF2_OUTPUT
                && info.empty() && secret.size() <= INT_MAX && salt.size() <= INT_MAX);
    }
    Bytes result(length);
    check(abc_ext_derive(native(profile), borrow(secret), borrow(salt), borrow(info), iterations,
                         borrow(std::span<Byte>(result))));
    return result;
}

Block encrypt(Profile profile, View key, View input) {
    return block(profile, key, input, false);
}

Block decrypt(Profile profile, View key, View input) {
    return block(profile, key, input, true);
}

Bytes seal(View key, View nonce, View aad, View plaintext) {
    gcm_parameters(key, nonce, aad, plaintext.size());
    Bytes result(plaintext.size() + ABC_EXT_GCM_TAG_SIZE);
    check(abc_ext_seal(borrow(key), borrow(nonce), borrow(aad), borrow(plaintext), borrow(std::span<Byte>(result))));
    return result;
}

std::optional<Bytes> open(View key, View nonce, View aad, View ciphertext_and_tag) {
    require(ciphertext_and_tag.size() >= ABC_EXT_GCM_TAG_SIZE);
    const auto length = ciphertext_and_tag.size() - ABC_EXT_GCM_TAG_SIZE;
    gcm_parameters(key, nonce, aad, length);
    Bytes result(length);
    auto status = abc_ext_open(borrow(key), borrow(nonce), borrow(aad), borrow(ciphertext_and_tag),
                               borrow(std::span<Byte>(result)));
    if (status == ABC_EXT_AUTH_FAILED) {
        return std::nullopt;
    }
    check(status);
    return result;
}

}
