#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::tuplehash128 {

using Items = std::span<const sponge::View>;

inline sponge::Bytes digest(Items items, sponge::View custom, std::size_t length) {
    return sponge::tuplehash(sponge::Strength::bits128, sponge::Output::fixed, items, custom, length);
}

}  // namespace abc::tuplehash128
