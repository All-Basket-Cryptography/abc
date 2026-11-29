#include "key_derivation.hpp"
#include "../../sponge/cpp/sponge.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace abc::key_derivation {
namespace {

struct HashParameters {
    const char* name;
    std::size_t width;
    std::size_t block;
};

HashParameters hash_parameters(Digest hash) {
    switch (hash) {
    case Digest::sha256: return {"SHA256", 32, 64};
    case Digest::sha384: return {"SHA384", 48, 128};
    case Digest::sha512: return {"SHA512", 64, 128};
    case Digest::sha3_256: return {"SHA3-256", 32, 136};
    }
    throw std::invalid_argument("unsupported digest");
}

struct DigestBlock {
    std::array<std::uint8_t, 64> bytes{};
    ~DigestBlock() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

struct SecretFrame {
    Bytes bytes;
    ~SecretFrame() {
        if (!bytes.empty()) {
            OPENSSL_cleanse(bytes.data(), bytes.size());
        }
    }
};

void validate(View secret, std::size_t length) {
    if (secret.empty() || length == 0 || length > 0x1fffffff) {
        throw std::invalid_argument("expected a nonempty secret and a supported positive output length");
    }
}

void append(Bytes& target, View input) {
    target.insert(target.end(), input.begin(), input.end());
}

void counter_at(Bytes& frame, std::size_t at, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        frame[at + i] = static_cast<std::uint8_t>(value >> (24 - 8 * i));
    }
}

void compute_hash(const HashParameters& params, View message, DigestBlock& output) {
    std::size_t written = 0;
    if (EVP_Q_digest(nullptr, params.name, nullptr, message.data(), message.size(),
                     output.bytes.data(), &written) != 1 || written != params.width) {
        throw std::runtime_error("OpenSSL digest failed");
    }
}

void compute_hmac(const HashParameters& params, View key, View message, DigestBlock& output) {
    std::size_t written = 0;
    if (EVP_Q_mac(nullptr, "HMAC", nullptr, params.name, nullptr, key.data(), key.size(), message.data(),
                  message.size(), output.bytes.data(), output.bytes.size(), &written) == nullptr
        || written != params.width) {
        throw std::runtime_error("OpenSSL HMAC failed");
    }
}

template<class Compute>
Bytes derive_blocks(std::size_t length, std::size_t width, Compute compute) {
    Bytes result(length);
    DigestBlock block;
    std::uint32_t index = 1;
    for (std::size_t offset = 0; offset < result.size(); ++index) {
        compute(index, block);
        const auto count = std::min(width, result.size() - offset);
        std::copy_n(block.bytes.begin(), count, result.begin() + offset);
        offset += count;
    }
    return result;
}

Bytes hash_counter(Digest hash, View secret, View info, std::size_t length, bool secret_first) {
    validate(secret, length);
    const auto params = hash_parameters(hash);
    SecretFrame message;
    message.bytes.reserve(4 + secret.size() + info.size());
    if (secret_first) {
        append(message.bytes, secret);
        message.bytes.resize(secret.size() + 4);
    } else {
        message.bytes.resize(4);
        append(message.bytes, secret);
    }
    append(message.bytes, info);
    const auto at = secret_first ? secret.size() : 0;
    return derive_blocks(length, params.width, [&](std::uint32_t i, DigestBlock& block) {
        counter_at(message.bytes, at, i);
        compute_hash(params, message.bytes, block);
    });
}

}  // namespace

Bytes counter(Digest hash, View key, View info, std::size_t length) {
    validate(key, length);
    const auto params = hash_parameters(hash);
    Bytes message(4);
    append(message, info);
    return derive_blocks(length, params.width, [&](std::uint32_t i, DigestBlock& block) {
        counter_at(message, 0, i);
        compute_hmac(params, key, message, block);
    });
}

Bytes one_step(Digest hash, View secret, View info, std::size_t length) {
    return hash_counter(hash, secret, info, length, false);
}

Bytes one_step_hmac(Digest hash, View secret, View info, View salt, std::size_t length) {
    validate(secret, length);
    const auto params = hash_parameters(hash);
    const std::array<std::uint8_t, 136> default_salt{};
    const View key = salt.empty() ? View(default_salt).first(params.block) : salt;
    SecretFrame message;
    message.bytes.resize(4);
    message.bytes.reserve(4 + secret.size() + info.size());
    append(message.bytes, secret);
    append(message.bytes, info);
    return derive_blocks(length, params.width, [&](std::uint32_t i, DigestBlock& block) {
        counter_at(message.bytes, 0, i);
        compute_hmac(params, key, message.bytes, block);
    });
}

Bytes x963(Digest hash, View secret, View info, std::size_t length) {
    return hash_counter(hash, secret, info, length, true);
}

Bytes tls_label(Digest hash, View secret, View label, View context, std::size_t length) {
    validate(secret, length);
    const auto params = hash_parameters(hash);
    if (secret.size() != params.width || label.empty() || label.size() > 249 || context.size() > 255
        || length > 255 * params.width) {
        throw std::invalid_argument("invalid TLS secret, label, context, or output length");
    }
    constexpr std::array<std::uint8_t, 6> prefix = {'t', 'l', 's', '1', '3', ' '};
    SecretFrame message;
    auto& frame = message.bytes;
    frame.resize(params.width);
    frame.push_back(static_cast<std::uint8_t>(length >> 8));
    frame.push_back(static_cast<std::uint8_t>(length));
    frame.push_back(static_cast<std::uint8_t>(label.size() + prefix.size()));
    append(frame, prefix);
    append(frame, label);
    frame.push_back(static_cast<std::uint8_t>(context.size()));
    append(frame, context);
    frame.push_back(0);
    return derive_blocks(length, params.width, [&](std::uint32_t i, DigestBlock& block) {
        frame.back() = static_cast<std::uint8_t>(i);
        compute_hmac(params, secret, View(frame).subspan(i == 1 ? params.width : 0), block);
        std::copy_n(block.bytes.begin(), params.width, frame.begin());
    });
}

Bytes kmac(unsigned strength, View key, View label, View context, std::size_t length) {
    validate(key, length);
    if (key.size() < strength / 8) {
        throw std::invalid_argument("key is too short for the selected KMAC profile");
    }
    const auto mode = strength == 128 ? abc::sponge::Strength::bits128 : abc::sponge::Strength::bits256;
    return abc::sponge::kmac(mode, abc::sponge::Output::fixed, key, context, label, length);
}

}  // namespace abc::key_derivation
