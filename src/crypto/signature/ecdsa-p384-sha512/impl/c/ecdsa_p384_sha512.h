#ifndef ABC_ECDSA_P384_SHA512_H
#define ABC_ECDSA_P384_SHA512_H

#include "../../../../../internal/providers/signature-verification/c/signature_verification.h"

static inline int abc_ecdsa_p384_sha512_verify(abc_signature_verification_input public_key,
    abc_signature_verification_input message, abc_signature_verification_input signature) {
    return abc_signature_verification_verify(17, public_key, message, signature);
}

#endif
