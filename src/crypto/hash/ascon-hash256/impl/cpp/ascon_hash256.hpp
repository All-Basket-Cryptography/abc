#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::ascon_hash256 {

inline sponge::Bytes digest(sponge::View message) {
    return sponge::ascon_hash256(message);
}

}  // namespace abc::ascon_hash256
