#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::cshake256 {

inline sponge::Bytes digest(sponge::View message, sponge::View name, sponge::View custom, std::size_t length) {
    return sponge::cshake(sponge::Strength::bits256, message, name, custom, length);
}

}  // namespace abc::cshake256
