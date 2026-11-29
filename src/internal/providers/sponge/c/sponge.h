#ifndef ABC_INTERNAL_SPONGE_H
#define ABC_INTERNAL_SPONGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *data;
    size_t len;
} abc_sponge_input;

enum { ABC_SPONGE_OK, ABC_SPONGE_INVALID_ARGUMENT };

int abc_sponge_cshake(unsigned strength, abc_sponge_input message, abc_sponge_input name,
                     abc_sponge_input custom, uint8_t *output, size_t output_len);
int abc_sponge_kmac(unsigned strength, int xof, abc_sponge_input key, abc_sponge_input message,
                   abc_sponge_input custom, uint8_t *output, size_t output_len);
int abc_sponge_tuple_hash(unsigned strength, int xof, const abc_sponge_input *tuple,
                         size_t tuple_len, abc_sponge_input custom, uint8_t *output, size_t output_len);
int abc_sponge_parallel_hash(unsigned strength, int xof, abc_sponge_input message, size_t block_size,
                            abc_sponge_input custom, uint8_t *output, size_t output_len);
int abc_sponge_turbo_shake(unsigned strength, abc_sponge_input message, uint8_t domain,
                          uint8_t *output, size_t output_len);
int abc_sponge_kt(unsigned strength, abc_sponge_input message, abc_sponge_input custom,
                  uint8_t *output, size_t output_len);
int abc_sponge_ascon_hash(abc_sponge_input message, uint8_t output[32]);
int abc_sponge_ascon_xof(abc_sponge_input message, uint8_t *output, size_t output_len);

#ifdef __cplusplus
}
#endif

#endif
