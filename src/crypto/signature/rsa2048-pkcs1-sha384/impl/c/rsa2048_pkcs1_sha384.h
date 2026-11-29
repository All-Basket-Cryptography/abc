#ifndef ABC_RSA2048_PKCS1_SHA384_H
#define ABC_RSA2048_PKCS1_SHA384_H

#include "../../../../../internal/providers/signature-verification/c/signature_verification.h"

static inline int abc_rsa2048_pkcs1_sha384_verify(abc_signature_verification_input public_key,
    abc_signature_verification_input message, abc_signature_verification_input signature) {
    return abc_signature_verification_verify(2, public_key, message, signature);
}

#endif
