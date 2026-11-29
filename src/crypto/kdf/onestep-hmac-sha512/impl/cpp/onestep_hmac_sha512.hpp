#pragma once

#include "../../../../../internal/providers/key-derivation/cpp/key_derivation.hpp"

namespace abc::onestep_hmac_sha512 {

inline key_derivation::Bytes derive(key_derivation::View secret, key_derivation::View info,
                                    key_derivation::View salt, std::size_t length) {
    return key_derivation::one_step_hmac(key_derivation::Digest::sha512, secret, info, salt, length);
}

}  // namespace abc::onestep_hmac_sha512
