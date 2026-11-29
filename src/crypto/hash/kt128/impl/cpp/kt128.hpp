#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::kt128 {

inline sponge::Bytes digest(sponge::View message, sponge::View custom, std::size_t length) {
    return sponge::kangarootwelve(sponge::Strength::bits128, message, custom, length);
}

}  // namespace abc::kt128
