#ifndef ABC_SIGNATURE_VERIFICATION_H
#define ABC_SIGNATURE_VERIFICATION_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const unsigned char *data;
    size_t len;
} abc_signature_verification_input;

int abc_signature_verification_verify(
    int profile,
    abc_signature_verification_input public_key,
    abc_signature_verification_input message,
    abc_signature_verification_input signature);

#ifdef __cplusplus
}
#endif

#endif
