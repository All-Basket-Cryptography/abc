#include "aes_aead.hpp"

#include <climits>
#include <stdexcept>

namespace abc::aes_aead {

namespace {
abc_aes_aead_input input(View view) {
    return {view.data(), view.size()};
}

void require_success(abc_aes_aead_status status) {
    switch (status) {
    case ABC_AES_AEAD_OK:
        return;
    case ABC_AES_AEAD_INVALID:
        throw std::invalid_argument("Invalid AES AEAD parameters");
    default:
        throw std::runtime_error("AES AEAD provider failure");
    }
}

abc_aes_aead_profile validate(Profile profile, View key, View nonce, View aad, std::size_t payload) {
    const auto id = static_cast<abc_aes_aead_profile>(profile);
    std::size_t key_size = 0;
    switch (profile) {
    case Profile::aes128_ccm: key_size = 16; break;
    case Profile::aes192_gcm:
    case Profile::aes192_ccm: key_size = 24; break;
    case Profile::aes256_ccm: key_size = 32; break;
    default: throw std::invalid_argument("Unknown AES AEAD profile");
    }
    if (key.size() != key_size || nonce.size() != ABC_AES_AEAD_NONCE_SIZE || aad.size() > INT_MAX
            || payload > abc_aes_aead_payload_limit(id)) {
        throw std::invalid_argument("Invalid AES AEAD parameters");
    }
    return id;
}
} // namespace

Bytes seal(Profile profile, View key, View nonce, View aad, View plaintext) {
    const auto id = validate(profile, key, nonce, aad, plaintext.size());
    Bytes packet(plaintext.size() + ABC_AES_AEAD_TAG_SIZE);
    require_success(abc_aes_aead_seal(id, input(key), input(nonce), input(aad), input(plaintext),
                                      {packet.data(), packet.size()}));
    return packet;
}

std::optional<Bytes> open(Profile profile, View key, View nonce, View aad, View packet) {
    const auto length = packet.size() < ABC_AES_AEAD_TAG_SIZE ? 0 : packet.size() - ABC_AES_AEAD_TAG_SIZE;
    const auto id = validate(profile, key, nonce, aad, length);
    Bytes plaintext(length);
    const auto status = abc_aes_aead_open(id, input(key), input(nonce), input(aad), input(packet),
                                           {plaintext.data(), plaintext.size()});
    if (status == ABC_AES_AEAD_AUTH_FAILED) {
        return std::nullopt;
    }
    require_success(status);
    return plaintext;
}
} // namespace abc::aes_aead
