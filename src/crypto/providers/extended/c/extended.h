#ifndef ABC_EXTENDED_CRYPTO_H
#define ABC_EXTENDED_CRYPTO_H

#include <stddef.h>
#include <limits.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ABC_EXT_SHA224,
    ABC_EXT_SHA384,
    ABC_EXT_SHA512_224,
    ABC_EXT_SHA512_256,
    ABC_EXT_SHA3_224,
    ABC_EXT_SHA3_384,
    ABC_EXT_SHA3_512,
    ABC_EXT_SHAKE128,
    ABC_EXT_BLAKE2S,
    ABC_EXT_HMAC_SHA384,
    ABC_EXT_HMAC_SHA512,
    ABC_EXT_HMAC_SHA3_256,
    ABC_EXT_HMAC_SHA3_512,
    ABC_EXT_HKDF_SHA384,
    ABC_EXT_HKDF_SHA512,
    ABC_EXT_PBKDF2_SHA384,
    ABC_EXT_PBKDF2_SHA512,
    ABC_EXT_AES128,
    ABC_EXT_AES192,
    ABC_EXT_AES128_GCM,
    ABC_EXT_PROFILE_COUNT
} abc_ext_profile;

typedef enum {
    ABC_EXT_OK,
    ABC_EXT_INVALID,
    ABC_EXT_AUTH_FAILED,
    ABC_EXT_PROVIDER_ERROR
} abc_ext_status;

typedef struct {
    const unsigned char *data;
    size_t len;
} abc_ext_bytes;

typedef struct {
    unsigned char *data;
    size_t len;
} abc_ext_output;

#define ABC_EXT_GCM_NONCE_SIZE 12u
#define ABC_EXT_GCM_TAG_SIZE 16u
#define ABC_EXT_AES_BLOCK_SIZE 16u
#define ABC_EXT_MAX_PBKDF2_OUTPUT ((size_t)INT_MAX / 8u)

abc_ext_profile abc_ext_lookup(const char *name);
const char *abc_ext_provider(void);

/* Storage must be readable or writable for its declared length. A null
 * pointer is permitted for a length of zero. Output length is exact.
 * Digest, authentication and derivation require disjoint buffers.
 */
abc_ext_status abc_ext_digest(abc_ext_profile profile, abc_ext_bytes input, abc_ext_output output);
abc_ext_status abc_ext_authenticate(abc_ext_profile profile, abc_ext_bytes key, abc_ext_bytes input,
                                   abc_ext_output output);
abc_ext_status abc_ext_derive(abc_ext_profile profile, abc_ext_bytes secret, abc_ext_bytes salt, abc_ext_bytes info,
                             size_t iterations, abc_ext_output output);
abc_ext_status abc_ext_block(abc_ext_profile profile, abc_ext_bytes key, abc_ext_bytes input, int decrypt,
                            abc_ext_output output);
/* Seal writes ciphertext followed by 16 tag bytes. Open copies plaintext
 * to the output only after the full tag verifies. Nonces must be unique
 * for a given key when sealing.
 */
abc_ext_status abc_ext_seal(abc_ext_bytes key, abc_ext_bytes nonce, abc_ext_bytes aad, abc_ext_bytes plaintext,
                           abc_ext_output ciphertext_and_tag);
abc_ext_status abc_ext_open(abc_ext_bytes key, abc_ext_bytes nonce, abc_ext_bytes aad,
                           abc_ext_bytes ciphertext_and_tag, abc_ext_output plaintext);

#ifdef __cplusplus
}
#endif
#endif
