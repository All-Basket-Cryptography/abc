#ifndef ABC_TLS13_EXPAND_LABEL_SHA256_H
#define ABC_TLS13_EXPAND_LABEL_SHA256_H

#include "../../../../../internal/providers/key-derivation/c/key_derivation.h"

/* Fills output with the derived keying material. */
static inline int abc_tls13_expand_label_sha256_derive(abc_kdf_input secret, abc_kdf_input label, abc_kdf_input context, uint8_t *output, size_t output_len) {
    return abc_kdf_tls13_expand_label(ABC_KDF_SHA256, secret, label, context, output, output_len);
}

#endif
