#ifndef ABC_AES_MODES_H
#define ABC_AES_MODES_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const unsigned char *data;
    size_t len;
} abc_aes_modes_input;

typedef struct {
    unsigned char *data;
    size_t len;
} abc_aes_modes_output;

typedef enum {
    ABC_AES_MODES_OK,
    ABC_AES_MODES_INVALID,
    ABC_AES_MODES_AUTH_FAILED,
    ABC_AES_MODES_PROVIDER_ERROR
} abc_aes_modes_status;

/* Profiles 1–18 are CBC, CTR, CMAC, SIV, KW and KWP, with increasing
 * AES key sizes of 128, 192 and 256 bits per group. IDs 19–20 are
 * AES-128-XTS and AES-256-XTS. SIV and XTS take two AES keys.
 *
 * CBC, CTR, and XTS take a 16-byte IV, initial counter, or tweak
 * respectively. SIV takes one associated-data component, which may be
 * empty. CMAC, KW, and KWP require an empty context. CMAC only seals.
 *
 * Call capacity with opening equal to 0 for seal or 1 for open. Its
 * bound covers the largest successful result. The output buffer may
 * be larger; written gives the actual size (notably for KWP). A null
 * data pointer is valid at length zero. Output and written are left
 * unchanged on every failure.
 */
abc_aes_modes_status abc_aes_modes_capacity(int profile, int opening,
    size_t input_len, size_t *bound);
abc_aes_modes_status abc_aes_modes_seal(int profile, abc_aes_modes_input key,
    abc_aes_modes_input context, abc_aes_modes_input input, abc_aes_modes_output out,
    size_t *written);
abc_aes_modes_status abc_aes_modes_open(int profile, abc_aes_modes_input key,
    abc_aes_modes_input context, abc_aes_modes_input input, abc_aes_modes_output out,
    size_t *written);
const char *abc_aes_modes_provider(void);

#ifdef __cplusplus
}
#endif
#endif
