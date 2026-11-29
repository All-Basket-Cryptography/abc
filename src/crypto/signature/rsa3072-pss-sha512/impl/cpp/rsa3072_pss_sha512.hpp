#pragma once

#include "../../../../../internal/providers/signature-verification/cpp/signature_verification.hpp"

namespace abc::rsa3072_pss_sha512 {
using signature_verification::View;

inline bool verify(View public_key, View message, View signature) {
    return signature_verification::verify(12, public_key, message, signature);
}
}
