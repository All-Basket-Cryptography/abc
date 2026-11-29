#ifndef ABC_AES_MODE_EXTENSIONS_H
#define ABC_AES_MODE_EXTENSIONS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const unsigned char *data;
    size_t len;
} abc_aes_mode_extensions_input;

typedef struct {
    unsigned char *data;
    size_t len;
} abc_aes_mode_extensions_output;

typedef enum {
    ABC_AES_MODE_EXTENSIONS_OK,
    ABC_AES_MODE_EXTENSIONS_INVALID,
    ABC_AES_MODE_EXTENSIONS_AUTH_FAILED,
    ABC_AES_MODE_EXTENSIONS_PROVIDER_ERROR
} abc_aes_mode_extensions_status;

/* IDs 1–18 denote CFB8, CFB128, OFB and CBC-CS1 through CBC-CS3.
 * IDs 19–21 denote GMAC. Each group uses 128-, 192- and 256-bit
 * keys in that order. Cipher IVs are 16 bytes and GMAC nonces are
 * 12 bytes. GMAC tags are 16 bytes. A null view is allowed at
 * length zero. Output bytes and written are preserved on failure.
 */
abc_aes_mode_extensions_status abc_aes_mode_extensions_capacity(int profile,
    size_t input_len, size_t *bound);
abc_aes_mode_extensions_status abc_aes_mode_extensions_seal(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output,
    size_t *written);
abc_aes_mode_extensions_status abc_aes_mode_extensions_open(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output,
    size_t *written);
abc_aes_mode_extensions_status abc_aes_mode_extensions_authenticate(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_output output,
    size_t *written);
abc_aes_mode_extensions_status abc_aes_mode_extensions_verify(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_input tag);
const char *abc_aes_mode_extensions_provider(void);

#ifdef __cplusplus
}
#endif
#endif
