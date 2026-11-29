#ifndef ABC_XCHACHA_CPP_HPP
#define ABC_XCHACHA_CPP_HPP

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace abc::xchacha {

using Bytes = std::vector<unsigned char>;
using View = std::span<const unsigned char>;

// Use distinct nonces for every message under a key and separate raw and AEAD keys.
Bytes xor_stream(View key, View nonce, std::uint32_t counter, View input);

// Seal appends a 16-byte tag. Open returns std::nullopt on authentication failure.
Bytes seal(View key, View nonce, View aad, View plaintext);
std::optional<Bytes> open(View key, View nonce, View aad, View packet);

} // namespace abc::xchacha

#endif
