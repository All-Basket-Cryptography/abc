#include "xchacha.hpp"
#include "../c/xchacha.h"

#include <stdexcept>

namespace abc::xchacha {

namespace {
abc_xchacha_input source(View bytes) {
    return {bytes.data(), bytes.size()};
}

abc_xchacha_output destination(Bytes &bytes) {
    return {bytes.data(), bytes.size()};
}

void require_success(abc_xchacha_status status) {
    switch (status) {
    case ABC_XCHACHA_OK:
        return;
    case ABC_XCHACHA_INVALID:
        throw std::invalid_argument("Invalid XChaCha parameters");
    default:
        throw std::runtime_error("XChaCha provider failure");
    }
}

void validate(View key, View nonce, View aad, std::size_t plaintext_length) {
    if (key.size() != ABC_XCHACHA_KEY_SIZE || nonce.size() != ABC_XCHACHA_NONCE_SIZE
            || aad.size() > ABC_XCHACHA_MAX_INPUT || plaintext_length > ABC_XCHACHA_MAX_PLAINTEXT) {
        throw std::invalid_argument("Invalid XChaCha20-Poly1305 parameters");
    }
}
} // namespace

Bytes xor_stream(View key, View nonce, std::uint32_t counter, View input) {
    if (key.size() != ABC_XCHACHA_KEY_SIZE || nonce.size() != ABC_XCHACHA_NONCE_SIZE
            || !abc_xchacha20_fits_counter(input.size(), counter)) {
        throw std::invalid_argument("Invalid XChaCha20 parameters");
    }
    Bytes result(input.size());
    require_success(abc_xchacha20_xor(source(key), source(nonce), counter, source(input), destination(result)));
    return result;
}

Bytes seal(View key, View nonce, View aad, View plaintext) {
    validate(key, nonce, aad, plaintext.size());
    Bytes packet(plaintext.size() + ABC_XCHACHA_TAG_SIZE);
    require_success(abc_xchacha20_poly1305_seal(source(key), source(nonce), source(aad), source(plaintext),
                                                destination(packet)));
    return packet;
}

std::optional<Bytes> open(View key, View nonce, View aad, View packet) {
    const auto length = packet.size() < ABC_XCHACHA_TAG_SIZE ? 0 : packet.size() - ABC_XCHACHA_TAG_SIZE;
    validate(key, nonce, aad, length);
    Bytes plaintext(length);
    const auto status = abc_xchacha20_poly1305_open(source(key), source(nonce), source(aad), source(packet),
                                                   destination(plaintext));
    if (status == ABC_XCHACHA_AUTH_FAILED) {
        return std::nullopt;
    }
    require_success(status);
    return plaintext;
}

} // namespace abc::xchacha
