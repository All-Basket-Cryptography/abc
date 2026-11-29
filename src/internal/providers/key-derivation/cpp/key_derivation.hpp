#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace abc::key_derivation {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

enum class Digest { sha256, sha384, sha512, sha3_256 };

Bytes counter(Digest hash, View key, View info, std::size_t length);
Bytes one_step(Digest hash, View secret, View info, std::size_t length);
Bytes one_step_hmac(Digest hash, View secret, View info, View salt, std::size_t length);
Bytes x963(Digest hash, View secret, View info, std::size_t length);
Bytes tls_label(Digest hash, View secret, View label, View context, std::size_t length);
Bytes kmac(unsigned strength, View key, View label, View context, std::size_t length);

}  // namespace abc::key_derivation
