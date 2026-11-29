#pragma once

#include "../c/aes_mode_extensions.h"

#include <span>
#include <vector>

namespace abc::aes_mode_extensions {
using Bytes = std::vector<unsigned char>;
using View = std::span<const unsigned char>;

Bytes seal(int profile, View key, View iv, View input);
Bytes open(int profile, View key, View iv, View input);
Bytes authenticate(int profile, View key, View nonce, View aad);
bool verify(int profile, View key, View nonce, View aad, View tag);
}
