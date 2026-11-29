#pragma once

#include "../../../../../internal/providers/signature-verification/cpp/signature_verification.hpp"

namespace abc::rsa2048_pkcs1_sha384 {
using signature_verification::View;

inline bool verify(View public_key, View message, View signature) {
    return signature_verification::verify(2, public_key, message, signature);
}
}
