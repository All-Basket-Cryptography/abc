#pragma once

#include "../../../../../internal/providers/key-derivation/cpp/key_derivation.hpp"

namespace abc::x963kdf_sha384 {

inline key_derivation::Bytes derive(key_derivation::View secret, key_derivation::View info, std::size_t length) {
    return key_derivation::x963(key_derivation::Digest::sha384, secret, info, length);
}

}  // namespace abc::x963kdf_sha384
