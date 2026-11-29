#include "extended.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <string.h>

typedef enum { FIXED_DIGEST, XOF, HMAC, HKDF, PBKDF2, AES_BLOCK, AEAD } operation;

typedef struct {
    const char *profile;
    operation op;
    const char *provider;
    size_t size;
} profile_descriptor;

static const profile_descriptor profiles[ABC_EXT_PROFILE_COUNT] = {
    {"sha224", FIXED_DIGEST, "SHA224", 28},
    {"sha384", FIXED_DIGEST, "SHA384", 48},
    {"sha512-224", FIXED_DIGEST, "SHA512-224", 28},
    {"sha512-256", FIXED_DIGEST, "SHA512-256", 32},
    {"sha3-224", FIXED_DIGEST, "SHA3-224", 28},
    {"sha3-384", FIXED_DIGEST, "SHA3-384", 48},
    {"sha3-512", FIXED_DIGEST, "SHA3-512", 64},
    {"shake128", XOF, "SHAKE128", 0},
    {"blake2s", FIXED_DIGEST, "BLAKE2S-256", 32},
    {"hmac-sha384", HMAC, "SHA384", 48},
    {"hmac-sha512", HMAC, "SHA512", 64},
    {"hmac-sha3-256", HMAC, "SHA3-256", 32},
    {"hmac-sha3-512", HMAC, "SHA3-512", 64},
    {"hkdf-sha384", HKDF, "SHA384", 48},
    {"hkdf-sha512", HKDF, "SHA512", 64},
    {"pbkdf2-hmac-sha384", PBKDF2, "SHA384", 48},
    {"pbkdf2-hmac-sha512", PBKDF2, "SHA512", 64},
    {"aes128", AES_BLOCK, "AES-128-ECB", 16},
    {"aes192", AES_BLOCK, "AES-192-ECB", 24},
    {"aes128-gcm", AEAD, "AES-128-GCM", 16},
};

static const unsigned char empty[1] = {0};

static int valid_bytes(abc_ext_bytes input) {
    return input.data != NULL || input.len == 0;
}

static int valid_output(abc_ext_output output) {
    return output.data != NULL || output.len == 0;
}

static const unsigned char *read_bytes(abc_ext_bytes input) {
    return input.len == 0 ? empty : input.data;
}

static const profile_descriptor *descriptor(abc_ext_profile profile) {
    return (unsigned)profile < ABC_EXT_PROFILE_COUNT ? &profiles[profile] : NULL;
}

abc_ext_profile abc_ext_lookup(const char *name) {
    for (unsigned i = 0; name != NULL && i < ABC_EXT_PROFILE_COUNT; ++i) {
        if (strcmp(name, profiles[i].profile) == 0) {
            return (abc_ext_profile)i;
        }
    }
    return ABC_EXT_PROFILE_COUNT;
}

const char *abc_ext_provider(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}

abc_ext_status abc_ext_digest(abc_ext_profile profile, abc_ext_bytes input, abc_ext_output output) {
    const profile_descriptor *entry = descriptor(profile);
    if (entry == NULL || !valid_bytes(input) || !valid_output(output)) {
        return ABC_EXT_INVALID;
    }
    if (entry->op == FIXED_DIGEST) {
        if (output.len != entry->size) {
            return ABC_EXT_INVALID;
        }
        size_t written = 0;
        int ok = EVP_Q_digest(NULL, entry->provider, NULL, read_bytes(input), input.len, output.data, &written);
        return ok == 1 && written == output.len ? ABC_EXT_OK : ABC_EXT_PROVIDER_ERROR;
    }
    if (entry->op != XOF) {
        return ABC_EXT_INVALID;
    }
    if (output.len == 0) {
        return ABC_EXT_OK;
    }
    EVP_MD *md = EVP_MD_fetch(NULL, entry->provider, NULL);
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    int ok = md != NULL && context != NULL && EVP_DigestInit_ex2(context, md, NULL) == 1
             && EVP_DigestUpdate(context, read_bytes(input), input.len) == 1
             && EVP_DigestFinalXOF(context, output.data, output.len) == 1;
    EVP_MD_CTX_free(context);
    EVP_MD_free(md);
    return ok ? ABC_EXT_OK : ABC_EXT_PROVIDER_ERROR;
}

static int hmac_once(const char *digest, abc_ext_bytes key, abc_ext_bytes input, abc_ext_output output) {
    size_t written = 0;
    return EVP_Q_mac(NULL, "HMAC", NULL, digest, NULL, read_bytes(key), key.len,
                     read_bytes(input), input.len, output.data, output.len, &written) != NULL
           && written == output.len;
}

abc_ext_status abc_ext_authenticate(abc_ext_profile profile, abc_ext_bytes key, abc_ext_bytes input,
                                   abc_ext_output output) {
    const profile_descriptor *entry = descriptor(profile);
    if (entry == NULL || entry->op != HMAC || !valid_bytes(key) || !valid_bytes(input)
            || !valid_output(output) || output.len != entry->size) {
        return ABC_EXT_INVALID;
    }
    return hmac_once(entry->provider, key, input, output) ? ABC_EXT_OK : ABC_EXT_PROVIDER_ERROR;
}

static EVP_MAC_CTX *hkdf_expand_seed(const char *digest, abc_ext_bytes prk) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *context = mac == NULL ? NULL : EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (context != NULL) {
        OSSL_PARAM parameters[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)digest, 0),
            OSSL_PARAM_construct_end()
        };
        if (EVP_MAC_init(context, prk.data, prk.len, parameters) != 1) {
            EVP_MAC_CTX_free(context);
            return NULL;
        }
    }
    return context;
}

static int hkdf_expand_block(EVP_MAC_CTX *seed, abc_ext_bytes info, size_t hash_size,
                             unsigned char counter, unsigned char block[64]) {
    EVP_MAC_CTX *state = EVP_MAC_CTX_dup(seed);
    size_t written = 0;
    int ok = state != NULL && (counter == 1 || EVP_MAC_update(state, block, hash_size) == 1)
             && EVP_MAC_update(state, read_bytes(info), info.len) == 1
             && EVP_MAC_update(state, &counter, 1) == 1
             && EVP_MAC_final(state, block, &written, hash_size) == 1
             && written == hash_size;
    EVP_MAC_CTX_free(state);
    return ok;
}

static abc_ext_status hkdf(const profile_descriptor *entry, abc_ext_bytes secret, abc_ext_bytes salt,
                           abc_ext_bytes info, abc_ext_output output) {
    unsigned char prk[64];
    if (output.len == 0) {
        return ABC_EXT_OK;
    }
    EVP_MAC_CTX *seed = NULL;
    if (hmac_once(entry->provider, salt, secret, (abc_ext_output){prk, entry->size})) {
        seed = hkdf_expand_seed(entry->provider, (abc_ext_bytes){prk, entry->size});
    }
    OPENSSL_cleanse(prk, sizeof(prk));
    if (seed == NULL) {
        return ABC_EXT_PROVIDER_ERROR;
    }
    unsigned char block[64];
    size_t offset = 0;
    unsigned int counter = 1;
    while (offset < output.len && hkdf_expand_block(seed, info, entry->size, (unsigned char)counter, block)) {
        size_t take = output.len - offset;
        if (take > entry->size) {
            take = entry->size;
        }
        memcpy(output.data + offset, block, take);
        offset += take;
        ++counter;
    }
    OPENSSL_cleanse(block, sizeof(block));
    EVP_MAC_CTX_free(seed);
    return offset == output.len ? ABC_EXT_OK : ABC_EXT_PROVIDER_ERROR;
}

abc_ext_status abc_ext_derive(abc_ext_profile profile, abc_ext_bytes secret, abc_ext_bytes salt, abc_ext_bytes info,
                             size_t iterations, abc_ext_output output) {
    const profile_descriptor *entry = descriptor(profile);
    if (entry == NULL || !valid_bytes(secret) || !valid_bytes(salt) || !valid_bytes(info) || !valid_output(output)) {
        return ABC_EXT_INVALID;
    }
    if (entry->op == HKDF) {
        if (iterations != 0 || output.len > 255 * entry->size) {
            return ABC_EXT_INVALID;
        }
        return hkdf(entry, secret, salt, info, output);
    }
    if (entry->op != PBKDF2 || info.len != 0 || secret.len > INT_MAX || salt.len > INT_MAX
            || iterations == 0 || iterations > INT_MAX || output.len == 0 || output.len > ABC_EXT_MAX_PBKDF2_OUTPUT) {
        return ABC_EXT_INVALID;
    }
    EVP_MD *digest = EVP_MD_fetch(NULL, entry->provider, NULL);
    int ok = digest != NULL && PKCS5_PBKDF2_HMAC((const char *)read_bytes(secret), (int)secret.len,
        read_bytes(salt), (int)salt.len, (int)iterations, digest, (int)output.len, output.data) == 1;
    EVP_MD_free(digest);
    return ok ? ABC_EXT_OK : ABC_EXT_PROVIDER_ERROR;
}

abc_ext_status abc_ext_block(abc_ext_profile profile, abc_ext_bytes key, abc_ext_bytes input, int decrypt,
                            abc_ext_output output) {
    const profile_descriptor *entry = descriptor(profile);
    if (entry == NULL || entry->op != AES_BLOCK || !valid_bytes(key) || !valid_bytes(input) || !valid_output(output)
            || key.len != entry->size || input.len != ABC_EXT_AES_BLOCK_SIZE || output.len != ABC_EXT_AES_BLOCK_SIZE
            || (decrypt != 0 && decrypt != 1)) {
        return ABC_EXT_INVALID;
    }
    unsigned char temporary[ABC_EXT_AES_BLOCK_SIZE + 2 * EVP_MAX_BLOCK_LENGTH];
    int written = 0, tail = 0;
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, entry->provider, NULL);
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int ok = cipher != NULL && context != NULL && EVP_CipherInit_ex2(context, cipher, key.data, NULL, !decrypt, NULL) == 1
             && EVP_CIPHER_CTX_set_padding(context, 0) == 1
             && EVP_CipherUpdate(context, temporary, &written, input.data, ABC_EXT_AES_BLOCK_SIZE) == 1
             && written >= 0 && written <= (int)ABC_EXT_AES_BLOCK_SIZE
             && EVP_CipherFinal_ex(context, temporary + written, &tail) == 1
             && tail >= 0 && written + tail == (int)ABC_EXT_AES_BLOCK_SIZE;
    if (ok) {
        memcpy(output.data, temporary, output.len);
    }
    OPENSSL_cleanse(temporary, sizeof(temporary));
    EVP_CIPHER_CTX_free(context);
    EVP_CIPHER_free(cipher);
    return ok ? ABC_EXT_OK : ABC_EXT_PROVIDER_ERROR;
}

static abc_ext_status gcm(abc_ext_bytes key, abc_ext_bytes nonce, abc_ext_bytes aad, abc_ext_bytes input,
                          abc_ext_output output, int encrypt) {
    if (!valid_bytes(key) || !valid_bytes(nonce) || !valid_bytes(aad) || !valid_bytes(input) || !valid_output(output)
            || key.len != 16 || nonce.len != ABC_EXT_GCM_NONCE_SIZE || aad.len > INT_MAX
            || (!encrypt && input.len < ABC_EXT_GCM_TAG_SIZE)) {
        return ABC_EXT_INVALID;
    }
    size_t length = encrypt ? input.len : input.len - ABC_EXT_GCM_TAG_SIZE;
    if (length > INT_MAX - EVP_MAX_BLOCK_LENGTH
            || output.len != (encrypt ? length + ABC_EXT_GCM_TAG_SIZE : length)) {
        return ABC_EXT_INVALID;
    }
    size_t capacity = length + 2 * EVP_MAX_BLOCK_LENGTH;
    unsigned char *temporary = OPENSSL_malloc(capacity);
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, profiles[ABC_EXT_AES128_GCM].provider, NULL);
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    abc_ext_status status = ABC_EXT_PROVIDER_ERROR;
    int ignored = 0, written = 0, tail = 0;
    int initialized = temporary != NULL && cipher != NULL && context != NULL
        && EVP_CipherInit_ex2(context, cipher, key.data, nonce.data, encrypt, NULL) == 1
        && (aad.len == 0 || EVP_CipherUpdate(context, NULL, &ignored, aad.data, (int)aad.len) == 1)
        && (length == 0 || EVP_CipherUpdate(context, temporary, &written, input.data, (int)length) == 1)
        && written >= 0 && (size_t)written <= length
        && (encrypt || EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, ABC_EXT_GCM_TAG_SIZE,
                                          (void *)(input.data + length)) == 1);
    if (initialized) {
        if (EVP_CipherFinal_ex(context, temporary + written, &tail) != 1) {
            status = encrypt ? ABC_EXT_PROVIDER_ERROR : ABC_EXT_AUTH_FAILED;
        } else if ((size_t)written + (size_t)tail == length && (!encrypt
                    || EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, ABC_EXT_GCM_TAG_SIZE,
                                            temporary + length) == 1)) {
            if (output.len != 0) {
                memcpy(output.data, temporary, output.len);
            }
            status = ABC_EXT_OK;
        }
    }
    EVP_CIPHER_CTX_free(context);
    EVP_CIPHER_free(cipher);
    OPENSSL_clear_free(temporary, capacity);
    return status;
}

abc_ext_status abc_ext_seal(abc_ext_bytes key, abc_ext_bytes nonce, abc_ext_bytes aad, abc_ext_bytes plaintext,
                           abc_ext_output ciphertext_and_tag) {
    return gcm(key, nonce, aad, plaintext, ciphertext_and_tag, 1);
}

abc_ext_status abc_ext_open(abc_ext_bytes key, abc_ext_bytes nonce, abc_ext_bytes aad,
                           abc_ext_bytes ciphertext_and_tag, abc_ext_output plaintext) {
    return gcm(key, nonce, aad, ciphertext_and_tag, plaintext, 0);
}
