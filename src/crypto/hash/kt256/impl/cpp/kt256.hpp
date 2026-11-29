#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::kt256 {

inline sponge::Bytes digest(sponge::View message, sponge::View custom, std::size_t length) {
    return sponge::kangarootwelve(sponge::Strength::bits256, message, custom, length);
}

}  // namespace abc::kt256
