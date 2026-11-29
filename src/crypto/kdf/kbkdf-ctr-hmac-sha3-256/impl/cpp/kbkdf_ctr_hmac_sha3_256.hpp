#pragma once

#include "../../../../../internal/providers/key-derivation/cpp/key_derivation.hpp"

namespace abc::kbkdf_ctr_hmac_sha3_256 {

inline key_derivation::Bytes derive(key_derivation::View key, key_derivation::View info, std::size_t length) {
    return key_derivation::counter(key_derivation::Digest::sha3_256, key, info, length);
}

}  // namespace abc::kbkdf_ctr_hmac_sha3_256
