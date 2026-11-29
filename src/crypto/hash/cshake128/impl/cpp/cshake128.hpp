#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::cshake128 {

inline sponge::Bytes digest(sponge::View message, sponge::View name, sponge::View custom, std::size_t length) {
    return sponge::cshake(sponge::Strength::bits128, message, name, custom, length);
}

}  // namespace abc::cshake128
