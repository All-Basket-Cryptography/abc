#ifndef ABC_RSA4096_PKCS1_SHA256_H
#define ABC_RSA4096_PKCS1_SHA256_H

#include "../../../../../internal/providers/signature-verification/c/signature_verification.h"

static inline int abc_rsa4096_pkcs1_sha256_verify(abc_signature_verification_input public_key,
    abc_signature_verification_input message, abc_signature_verification_input signature) {
    return abc_signature_verification_verify(13, public_key, message, signature);
}

#endif
