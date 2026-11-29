#ifndef ABC_INTEROP_HPP
#define ABC_INTEROP_HPP

#include "../c/interop.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace abc::interop {

using View = std::span<const std::uint8_t>;
using Bytes = std::vector<std::uint8_t>;

Bytes run(int profile, View key, View input, View context, std::uint64_t factor, std::size_t size);

}

#endif
