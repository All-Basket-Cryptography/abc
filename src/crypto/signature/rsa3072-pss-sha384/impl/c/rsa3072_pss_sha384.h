#ifndef ABC_RSA3072_PSS_SHA384_H
#define ABC_RSA3072_PSS_SHA384_H

#include "../../../../../internal/providers/signature-verification/c/signature_verification.h"

static inline int abc_rsa3072_pss_sha384_verify(abc_signature_verification_input public_key,
    abc_signature_verification_input message, abc_signature_verification_input signature) {
    return abc_signature_verification_verify(11, public_key, message, signature);
}

#endif
