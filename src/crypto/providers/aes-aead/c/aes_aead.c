#include "aes_aead.h"

#include <limits.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

typedef struct {
    const char *name;
    const char *provider;
    size_t key_size;
    size_t limit;
    int ccm;
} profile_descriptor;

static const profile_descriptor profiles[] = {
    {"aes192-gcm", "AES-192-GCM", 24u, (size_t)INT_MAX - ABC_AES_AEAD_TAG_SIZE, 0},
    {"aes128-ccm", "AES-128-CCM", 16u, 0xffffffu, 1},
    {"aes192-ccm", "AES-192-CCM", 24u, 0xffffffu, 1},
    {"aes256-ccm", "AES-256-CCM", 32u, 0xffffffu, 1}
};

abc_aes_aead_profile abc_aes_aead_lookup(const char *name) {
    for (unsigned int i = 0; i < ABC_AES_AEAD_PROFILE_COUNT; ++i) {
        if (name != NULL && strcmp(name, profiles[i].name) == 0) {
            return (abc_aes_aead_profile)i;
        }
    }
    return ABC_AES_AEAD_PROFILE_COUNT;
}

size_t abc_aes_aead_payload_limit(abc_aes_aead_profile profile) {
    if ((unsigned int)profile >= ABC_AES_AEAD_PROFILE_COUNT) {
        return 0;
    }
    return profiles[profile].limit;
}

const char *abc_aes_aead_provider(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}

static int valid(abc_aes_aead_input input) {
    return input.data != NULL || input.len == 0;
}

static int initialize(EVP_CIPHER_CTX *context, const EVP_CIPHER *cipher,
                      const profile_descriptor *profile, abc_aes_aead_input key,
                      abc_aes_aead_input nonce, unsigned char *tag,
                      int length, int encrypt) {
    if (EVP_CipherInit_ex2(context, cipher, NULL, NULL, encrypt, NULL) != 1
            || EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_IVLEN, ABC_AES_AEAD_NONCE_SIZE, NULL) != 1
            || ((profile->ccm || !encrypt)
                && EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG,
                                      ABC_AES_AEAD_TAG_SIZE, tag) != 1)
            || EVP_CipherInit_ex2(context, NULL, key.data, nonce.data, encrypt, NULL) != 1) {
        return 0;
    }
    int ignored = 0;
    /* CCM authenticates the message length in B0 before passing AAD. */
    return !profile->ccm || EVP_CipherUpdate(context, NULL, &ignored, NULL, length) == 1;
}

static abc_aes_aead_status crypt(abc_aes_aead_profile id, abc_aes_aead_input key,
    abc_aes_aead_input nonce, abc_aes_aead_input aad, abc_aes_aead_input input,
    abc_aes_aead_output output, int encrypt) {
    if ((unsigned int)id >= ABC_AES_AEAD_PROFILE_COUNT || !valid(key)
            || !valid(nonce) || !valid(aad) || !valid(input) || (output.data == NULL && output.len != 0)) {
        return ABC_AES_AEAD_INVALID;
    }
    const profile_descriptor *profile = &profiles[id];
    if (key.len != profile->key_size || nonce.len != ABC_AES_AEAD_NONCE_SIZE || aad.len > INT_MAX) {
        return ABC_AES_AEAD_INVALID;
    }
    if (!encrypt && input.len < ABC_AES_AEAD_TAG_SIZE) {
        return ABC_AES_AEAD_AUTH_FAILED;
    }
    size_t length = encrypt ? input.len : input.len - ABC_AES_AEAD_TAG_SIZE;
    if (length > profile->limit || output.len != length + (encrypt ? ABC_AES_AEAD_TAG_SIZE : 0)) {
        return ABC_AES_AEAD_INVALID;
    }

    size_t capacity = length + 2u * EVP_MAX_BLOCK_LENGTH + ABC_AES_AEAD_TAG_SIZE;
    unsigned char *scratch = OPENSSL_malloc(capacity);
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, profile->provider, NULL);
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    abc_aes_aead_status status = ABC_AES_AEAD_PROVIDER_ERROR;
    unsigned char received[ABC_AES_AEAD_TAG_SIZE];
    unsigned char empty = 0;
    int ignored = 0, written = 0, tail = 0;

    if (!encrypt) {
        memcpy(received, input.data + length, sizeof(received));
    }
    if (scratch == NULL || cipher == NULL || context == NULL
            || !initialize(context, cipher, profile, key, nonce, encrypt ? NULL : received, (int)length, encrypt)
            || (aad.len != 0 && EVP_CipherUpdate(context, NULL, &ignored, aad.data, (int)aad.len) != 1)) {
        goto cleanup;
    }

    /* Even an empty CCM packet is authenticated at the payload update. */
    if (EVP_CipherUpdate(context, scratch, &written, length ? input.data : &empty, (int)length) != 1) {
        if (profile->ccm && !encrypt) {
            status = ABC_AES_AEAD_AUTH_FAILED;
        }
        goto cleanup;
    }
    if (written < 0 || (size_t)written > length) {
        goto cleanup;
    }
    if (encrypt || !profile->ccm) {
        if (EVP_CipherFinal_ex(context, scratch + written, &tail) != 1) {
            if (!encrypt) {
                status = ABC_AES_AEAD_AUTH_FAILED;
            }
            goto cleanup;
        }
    }
    if (tail < 0 || (size_t)written + (size_t)tail != length
            || (encrypt && EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG,
                ABC_AES_AEAD_TAG_SIZE, scratch + length) != 1)) {
        goto cleanup;
    }

    if (output.len != 0) {
        memcpy(output.data, scratch, output.len);
    }
    status = ABC_AES_AEAD_OK;

cleanup:
    EVP_CIPHER_CTX_free(context);
    EVP_CIPHER_free(cipher);
    OPENSSL_clear_free(scratch, capacity);
    return status;
}

abc_aes_aead_status abc_aes_aead_seal(abc_aes_aead_profile profile,
    abc_aes_aead_input key, abc_aes_aead_input nonce, abc_aes_aead_input aad,
    abc_aes_aead_input plaintext, abc_aes_aead_output packet) {
    return crypt(profile, key, nonce, aad, plaintext, packet, 1);
}

abc_aes_aead_status abc_aes_aead_open(abc_aes_aead_profile profile,
    abc_aes_aead_input key, abc_aes_aead_input nonce, abc_aes_aead_input aad,
    abc_aes_aead_input packet, abc_aes_aead_output plaintext) {
    return crypt(profile, key, nonce, aad, packet, plaintext, 0);
}
