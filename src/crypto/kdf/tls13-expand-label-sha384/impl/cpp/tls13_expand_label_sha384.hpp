#pragma once

#include "../../../../../internal/providers/key-derivation/cpp/key_derivation.hpp"

namespace abc::tls13_expand_label_sha384 {

inline key_derivation::Bytes derive(key_derivation::View secret, key_derivation::View label,
                                    key_derivation::View context, std::size_t length) {
    return key_derivation::tls_label(key_derivation::Digest::sha384, secret, label, context, length);
}

}  // namespace abc::tls13_expand_label_sha384
