#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::tuplehashxof256 {

using Items = std::span<const sponge::View>;

inline sponge::Bytes digest(Items items, sponge::View custom, std::size_t length) {
    return sponge::tuplehash(sponge::Strength::bits256, sponge::Output::extendable, items, custom, length);
}

}  // namespace abc::tuplehashxof256
