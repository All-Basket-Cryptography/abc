#pragma once

#include "../../../../../internal/providers/sponge/cpp/sponge.hpp"

namespace abc::kmac256 {

inline sponge::Bytes authenticate(sponge::View key, sponge::View message, sponge::View custom, std::size_t length) {
    return sponge::kmac(sponge::Strength::bits256, sponge::Output::fixed, key, message, custom, length);
}

}  // namespace abc::kmac256
