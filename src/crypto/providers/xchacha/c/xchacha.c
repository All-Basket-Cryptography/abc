#include "xchacha.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

_Static_assert(INT_MAX >= ABC_XCHACHA_MAX_INPUT, "OpenSSL EVP requires a signed 32-bit length");

static uint32_t load32(const unsigned char *input) {
    return (uint32_t)input[0] | ((uint32_t)input[1] << 8)
        | ((uint32_t)input[2] << 16) | ((uint32_t)input[3] << 24);
}

static void store32(unsigned char *output, uint32_t word) {
    for (unsigned int i = 0; i < 4; ++i) {
        output[i] = (unsigned char)(word >> (8 * i));
    }
}

static uint32_t rotl(uint32_t word, unsigned int count) {
    return (word << count) | (word >> (32 - count));
}

static void quarter(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b;
    *d = rotl(*d ^ *a, 16);
    *c += *d;
    *b = rotl(*b ^ *c, 12);
    *a += *b;
    *d = rotl(*d ^ *a, 8);
    *c += *d;
    *b = rotl(*b ^ *c, 7);
}

static void hchacha20(unsigned char *subkey, const unsigned char *key, const unsigned char *nonce) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (size_t i = 0; i < 8; ++i) {
        s[4 + i] = load32(key + 4 * i);
    }
    for (size_t i = 0; i < 4; ++i) {
        s[12 + i] = load32(nonce + 4 * i);
    }
    for (unsigned int round = 0; round < 10; ++round) {
        quarter(&s[0], &s[4], &s[8], &s[12]);
        quarter(&s[1], &s[5], &s[9], &s[13]);
        quarter(&s[2], &s[6], &s[10], &s[14]);
        quarter(&s[3], &s[7], &s[11], &s[15]);
        quarter(&s[0], &s[5], &s[10], &s[15]);
        quarter(&s[1], &s[6], &s[11], &s[12]);
        quarter(&s[2], &s[7], &s[8], &s[13]);
        quarter(&s[3], &s[4], &s[9], &s[14]);
    }
    for (size_t i = 0; i < 4; ++i) {
        store32(subkey + 4 * i, s[i]);
        store32(subkey + 16 + 4 * i, s[12 + i]);
    }
    OPENSSL_cleanse(s, sizeof(s));
}

const char *abc_xchacha_provider(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}

int abc_xchacha20_fits_counter(size_t length, uint32_t counter) {
    return length <= ABC_XCHACHA_MAX_INPUT
        && (length == 0 || (length - 1) / 64 < (UINT64_C(1) << 32) - counter);
}

static int valid_input(abc_xchacha_input input) {
    return input.data != NULL || input.len == 0;
}

static int valid_buffers(abc_xchacha_input key, abc_xchacha_input nonce,
    abc_xchacha_input input, abc_xchacha_output output) {
    return key.data != NULL && key.len == ABC_XCHACHA_KEY_SIZE
        && nonce.data != NULL && nonce.len == ABC_XCHACHA_NONCE_SIZE
        && valid_input(input) && (output.data != NULL || output.len == 0);
}

abc_xchacha_status abc_xchacha20_xor(abc_xchacha_input key, abc_xchacha_input nonce,
    uint32_t counter, abc_xchacha_input input, abc_xchacha_output output) {
    if (!valid_buffers(key, nonce, input, output) || output.len != input.len
            || !abc_xchacha20_fits_counter(input.len, counter)) {
        return ABC_XCHACHA_INVALID;
    }
    if (input.len == 0) {
        return ABC_XCHACHA_OK;
    }

    unsigned char iv[16] = {0};
    unsigned char subkey[ABC_XCHACHA_KEY_SIZE];
    /* EVP uses a 64-bit counter. The validated 32-bit interval keeps its
     * upper word zero, matching the first word of the IETF nonce. */
    store32(iv, counter);
    memcpy(iv + 8, nonce.data + 16, 8);
    hchacha20(subkey, key.data, nonce.data);

    size_t capacity = input.len + 2u * EVP_MAX_BLOCK_LENGTH;
    unsigned char *scratch = OPENSSL_malloc(capacity);
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "CHACHA20", NULL);
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    abc_xchacha_status status = ABC_XCHACHA_PROVIDER_ERROR;
    int written = 0, tail = 0;
    if (scratch != NULL && cipher != NULL && context != NULL
            && EVP_CipherInit_ex2(context, cipher, subkey, iv, 1, NULL) == 1
            && EVP_CipherUpdate(context, scratch, &written, input.data, (int)input.len) == 1
            && written >= 0 && (size_t)written <= input.len
            && EVP_CipherFinal_ex(context, scratch + written, &tail) == 1
            && tail >= 0 && (size_t)written + (size_t)tail == input.len) {
        memcpy(output.data, scratch, output.len);
        status = ABC_XCHACHA_OK;
    }
    EVP_CIPHER_CTX_free(context);
    EVP_CIPHER_free(cipher);
    OPENSSL_clear_free(scratch, capacity);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    return status;
}

static abc_xchacha_status aead(abc_xchacha_input key, abc_xchacha_input nonce,
    abc_xchacha_input aad, abc_xchacha_input input, abc_xchacha_output output, int encrypt) {
    if (!valid_buffers(key, nonce, input, output) || !valid_input(aad)
            || aad.len > ABC_XCHACHA_MAX_INPUT) {
        return ABC_XCHACHA_INVALID;
    }
    if (!encrypt && input.len < ABC_XCHACHA_TAG_SIZE) {
        return ABC_XCHACHA_AUTH_FAILED;
    }
    size_t length = encrypt ? input.len : input.len - ABC_XCHACHA_TAG_SIZE;
    if (length > ABC_XCHACHA_MAX_PLAINTEXT || output.len != length + (encrypt ? ABC_XCHACHA_TAG_SIZE : 0)) {
        return ABC_XCHACHA_INVALID;
    }

    unsigned char iv[12] = {0};
    unsigned char subkey[ABC_XCHACHA_KEY_SIZE];
    memcpy(iv + 4, nonce.data + 16, 8);
    hchacha20(subkey, key.data, nonce.data);

    size_t capacity = length + 2u * EVP_MAX_BLOCK_LENGTH + ABC_XCHACHA_TAG_SIZE;
    unsigned char *scratch = OPENSSL_malloc(capacity);
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "CHACHA20-POLY1305", NULL);
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    abc_xchacha_status status = ABC_XCHACHA_PROVIDER_ERROR;
    unsigned char received[ABC_XCHACHA_TAG_SIZE];
    int ignored = 0, written = 0, tail = 0;
    if (scratch == NULL || cipher == NULL || context == NULL
            || EVP_CipherInit_ex2(context, cipher, subkey, iv, encrypt, NULL) != 1
            || (aad.len != 0 && EVP_CipherUpdate(context, NULL, &ignored, aad.data, (int)aad.len) != 1)
            || (length != 0 && EVP_CipherUpdate(context, scratch, &written, input.data, (int)length) != 1)
            || written < 0 || (size_t)written > length) {
        goto cleanup;
    }
    if (!encrypt) {
        memcpy(received, input.data + length, sizeof(received));
        if (EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, sizeof(received), received) != 1) {
            goto cleanup;
        }
    }
    if (EVP_CipherFinal_ex(context, scratch + written, &tail) != 1) {
        status = encrypt ? ABC_XCHACHA_PROVIDER_ERROR : ABC_XCHACHA_AUTH_FAILED;
        goto cleanup;
    }
    if (tail < 0 || (size_t)written + (size_t)tail != length
            || (encrypt && EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG,
                ABC_XCHACHA_TAG_SIZE, scratch + length) != 1)) {
        goto cleanup;
    }
    if (output.len != 0) {
        memcpy(output.data, scratch, output.len);
    }
    status = ABC_XCHACHA_OK;

cleanup:
    EVP_CIPHER_CTX_free(context);
    EVP_CIPHER_free(cipher);
    OPENSSL_clear_free(scratch, capacity);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    return status;
}

abc_xchacha_status abc_xchacha20_poly1305_seal(abc_xchacha_input key, abc_xchacha_input nonce,
    abc_xchacha_input aad, abc_xchacha_input plaintext, abc_xchacha_output packet) {
    return aead(key, nonce, aad, plaintext, packet, 1);
}

abc_xchacha_status abc_xchacha20_poly1305_open(abc_xchacha_input key, abc_xchacha_input nonce,
    abc_xchacha_input aad, abc_xchacha_input packet, abc_xchacha_output plaintext) {
    return aead(key, nonce, aad, packet, plaintext, 0);
}
