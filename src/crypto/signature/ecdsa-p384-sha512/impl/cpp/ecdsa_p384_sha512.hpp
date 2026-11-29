#pragma once

#include "../../../../../internal/providers/signature-verification/cpp/signature_verification.hpp"

namespace abc::ecdsa_p384_sha512 {
using signature_verification::View;

inline bool verify(View public_key, View message, View signature) {
    return signature_verification::verify(17, public_key, message, signature);
}
}
