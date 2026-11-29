#ifndef ABC_RSA3072_PKCS1_SHA384_H
#define ABC_RSA3072_PKCS1_SHA384_H

#include "../../../../../internal/providers/signature-verification/c/signature_verification.h"

static inline int abc_rsa3072_pkcs1_sha384_verify(abc_signature_verification_input public_key,
    abc_signature_verification_input message, abc_signature_verification_input signature) {
    return abc_signature_verification_verify(8, public_key, message, signature);
}

#endif
