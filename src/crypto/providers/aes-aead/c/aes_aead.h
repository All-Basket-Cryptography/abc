#ifndef ABC_AES_AEAD_H
#define ABC_AES_AEAD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ABC_AES192_GCM,
    ABC_AES128_CCM,
    ABC_AES192_CCM,
    ABC_AES256_CCM,
    ABC_AES_AEAD_PROFILE_COUNT
} abc_aes_aead_profile;

typedef enum {
    ABC_AES_AEAD_OK,
    ABC_AES_AEAD_INVALID,
    ABC_AES_AEAD_AUTH_FAILED,
    ABC_AES_AEAD_PROVIDER_ERROR
} abc_aes_aead_status;

typedef struct {
    const unsigned char *data;
    size_t len;
} abc_aes_aead_input;

typedef struct {
    unsigned char *data;
    size_t len;
} abc_aes_aead_output;

#define ABC_AES_AEAD_NONCE_SIZE 12u
#define ABC_AES_AEAD_TAG_SIZE 16u

abc_aes_aead_profile abc_aes_aead_lookup(const char *name);
size_t abc_aes_aead_payload_limit(abc_aes_aead_profile profile);
const char *abc_aes_aead_provider(void);

/* Buffers must be valid for their declared lengths. Null is valid at length
 * zero. Output must be exactly plaintext length plus 16 on seal, or packet
 * length minus 16 on open. The packet is ciphertext followed by the tag.
 * The caller assigns a unique 12-byte nonce for every seal under a key.
 * Output is copied from private storage after all provider checks succeed.
 * A short packet returns ABC_AES_AEAD_AUTH_FAILED after parameter checks.
 */
abc_aes_aead_status abc_aes_aead_seal(abc_aes_aead_profile profile,
    abc_aes_aead_input key, abc_aes_aead_input nonce, abc_aes_aead_input aad,
    abc_aes_aead_input plaintext, abc_aes_aead_output packet);
abc_aes_aead_status abc_aes_aead_open(abc_aes_aead_profile profile,
    abc_aes_aead_input key, abc_aes_aead_input nonce, abc_aes_aead_input aad,
    abc_aes_aead_input packet, abc_aes_aead_output plaintext);

#ifdef __cplusplus
}
#endif
#endif
