#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::parallelhashxof128 {

inline sponge::Bytes digest(sponge::View message, std::size_t block_size,
                            sponge::View custom, std::size_t length) {
    return sponge::parallelhash(sponge::Strength::bits128, sponge::Output::extendable, message, block_size, custom, length);
}

}  // namespace abc::parallelhashxof128
