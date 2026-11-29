#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace abc::sponge {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

enum class Strength { bits128, bits256 };
enum class Output { fixed, extendable };

Bytes cshake(Strength strength, View message, View name, View custom, std::size_t length);
Bytes kmac(Strength strength, Output mode, View key, View message, View custom, std::size_t length);
Bytes tuplehash(Strength strength, Output mode, std::span<const View> items, View custom, std::size_t length);
Bytes parallelhash(Strength strength, Output mode, View message, std::size_t block_size, View custom,
                   std::size_t length);
Bytes turboshake(Strength strength, View message, std::uint8_t domain, std::size_t length);
Bytes kangarootwelve(Strength strength, View message, View custom, std::size_t length);

Bytes ascon_hash256(View message);
Bytes ascon_xof128(View message, std::size_t length);

}  // namespace abc::sponge
