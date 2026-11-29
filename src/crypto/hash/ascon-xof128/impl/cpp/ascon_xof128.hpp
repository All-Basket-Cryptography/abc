#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::ascon_xof128 {

inline sponge::Bytes digest(sponge::View message, std::size_t length) {
    return sponge::ascon_xof128(message, length);
}

}  // namespace abc::ascon_xof128
