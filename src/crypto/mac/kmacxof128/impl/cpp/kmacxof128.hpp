#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::kmacxof128 {

inline sponge::Bytes authenticate(sponge::View key, sponge::View message, sponge::View custom, std::size_t length) {
    return sponge::kmac(sponge::Strength::bits128, sponge::Output::extendable, key, message, custom, length);
}

}  // namespace abc::kmacxof128
