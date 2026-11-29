#ifndef ABC_AES_MODES_CPP_HPP
#define ABC_AES_MODES_CPP_HPP

#include "../c/aes_modes.h"

#include <optional>
#include <span>
#include <vector>

namespace abc::aes_modes {

using Bytes = std::vector<unsigned char>;
using View = std::span<const unsigned char>;

Bytes seal(int profile, View key, View context, View input);
std::optional<Bytes> open(int profile, View key, View context, View input);

} // namespace abc::aes_modes

#endif
