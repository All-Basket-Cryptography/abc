#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::turboshake128 {

inline sponge::Bytes digest(sponge::View message, std::uint8_t domain, std::size_t length) {
    return sponge::turboshake(sponge::Strength::bits128, message, domain, length);
}

}  // namespace abc::turboshake128
