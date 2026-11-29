#pragma once

#include "../../../../../internal/providers/key-derivation/cpp/key_derivation.hpp"

namespace abc::kbkdf_kmac128 {

inline key_derivation::Bytes derive(key_derivation::View key, key_derivation::View label,
                                    key_derivation::View context, std::size_t length) {
    return key_derivation::kmac(128, key, label, context, length);
}

}  // namespace abc::kbkdf_kmac128
