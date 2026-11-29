#pragma once

#include "../../../../../internal/providers/signature-verification/cpp/signature_verification.hpp"

namespace abc::ecdsa_secp256k1_sha256 {
using signature_verification::View;

inline bool verify(View public_key, View message, View signature) {
    return signature_verification::verify(19, public_key, message, signature);
}
}
