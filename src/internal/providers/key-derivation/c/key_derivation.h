#ifndef ABC_INTERNAL_KEY_DERIVATION_H
#define ABC_INTERNAL_KEY_DERIVATION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *data;
    size_t len;
} abc_kdf_input;

typedef enum {
    ABC_KDF_SHA256,
    ABC_KDF_SHA384,
    ABC_KDF_SHA512,
    ABC_KDF_SHA3256
} abc_kdf_hash;

enum { ABC_KDF_OK, ABC_KDF_INVALID_ARGUMENT, ABC_KDF_PROVIDER_FAILURE };

int abc_kdf_counter_hmac(abc_kdf_hash algorithm, abc_kdf_input key, abc_kdf_input fixed_info,
                         uint8_t *output, size_t output_len);
int abc_kdf_one_step(abc_kdf_hash algorithm, abc_kdf_input secret, abc_kdf_input info,
                     uint8_t *output, size_t output_len);
int abc_kdf_one_step_hmac(abc_kdf_hash algorithm, abc_kdf_input secret, abc_kdf_input info,
                          abc_kdf_input salt, uint8_t *output, size_t output_len);
int abc_kdf_x963(abc_kdf_hash algorithm, abc_kdf_input secret, abc_kdf_input shared_info,
                 uint8_t *output, size_t output_len);
int abc_kdf_tls13_expand_label(abc_kdf_hash algorithm, abc_kdf_input secret,
                               abc_kdf_input label, abc_kdf_input context,
                               uint8_t *output, size_t output_len);
int abc_kdf_kmac(unsigned strength, abc_kdf_input key, abc_kdf_input label, abc_kdf_input context,
                 uint8_t *output, size_t output_len);

#ifdef __cplusplus
}
#endif

#endif
