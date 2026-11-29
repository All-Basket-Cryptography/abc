#ifndef ABC_XCHACHA_H
#define ABC_XCHACHA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ABC_XCHACHA_KEY_SIZE 32u
#define ABC_XCHACHA_NONCE_SIZE 24u
#define ABC_XCHACHA_TAG_SIZE 16u
#define ABC_XCHACHA_MAX_INPUT ((size_t)0x7fffffffu)
#define ABC_XCHACHA_MAX_PLAINTEXT (ABC_XCHACHA_MAX_INPUT - ABC_XCHACHA_TAG_SIZE)

typedef enum {
    ABC_XCHACHA_OK,
    ABC_XCHACHA_INVALID,
    ABC_XCHACHA_AUTH_FAILED,
    ABC_XCHACHA_PROVIDER_ERROR
} abc_xchacha_status;

typedef struct {
    const unsigned char *data;
    size_t len;
} abc_xchacha_input;

typedef struct {
    unsigned char *data;
    size_t len;
} abc_xchacha_output;

const char *abc_xchacha_provider(void);
int abc_xchacha20_fits_counter(size_t length, uint32_t counter);

/* Buffers must be valid for their declared lengths (NULL at zero). Every
 * operation accepts overlapping buffers and leaves output unchanged on error.
 * The raw stream is unauthenticated. Use a unique nonce for each message per
 * key and a separate key for AEAD. Input and output must be equally long.
 */
abc_xchacha_status abc_xchacha20_xor(abc_xchacha_input key, abc_xchacha_input nonce,
    uint32_t counter, abc_xchacha_input input, abc_xchacha_output output);

/* Seal emits ciphertext followed by a 16-byte tag. Use a fresh 24-byte nonce
 * for every seal under a key. AAD is limited to ABC_XCHACHA_MAX_INPUT bytes.
 * The exact destination sizes are plaintext length plus 16 for seal and
 * packet length minus 16 for open. A short packet fails authentication.
 */
abc_xchacha_status abc_xchacha20_poly1305_seal(abc_xchacha_input key, abc_xchacha_input nonce,
    abc_xchacha_input aad, abc_xchacha_input plaintext, abc_xchacha_output packet);
abc_xchacha_status abc_xchacha20_poly1305_open(abc_xchacha_input key, abc_xchacha_input nonce,
    abc_xchacha_input aad, abc_xchacha_input packet, abc_xchacha_output plaintext);

#ifdef __cplusplus
}
#endif
#endif
