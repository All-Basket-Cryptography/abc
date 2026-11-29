#pragma once

#include "../../../../../internal/providers/key-derivation/cpp/key_derivation.hpp"

namespace abc::onestep_sha3_256 {

inline key_derivation::Bytes derive(key_derivation::View secret, key_derivation::View info, std::size_t length) {
    return key_derivation::one_step(key_derivation::Digest::sha3_256, secret, info, length);
}

}  // namespace abc::onestep_sha3_256
