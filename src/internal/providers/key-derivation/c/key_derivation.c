#include "key_derivation.h"

#include <stdbool.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "../../sponge/c/sponge.h"

typedef struct {
    const char *name;
    size_t width;
    size_t block_size;
} digest_profile;

static const digest_profile *profile(abc_kdf_hash algorithm) {
    static const digest_profile profiles[] = {
        {"SHA256", 32, 64}, {"SHA384", 48, 128}, {"SHA512", 64, 128}, {"SHA3-256", 32, 136},
    };
    return (unsigned)algorithm < sizeof(profiles) / sizeof(profiles[0]) ? &profiles[algorithm] : NULL;
}

static bool valid_input(abc_kdf_input input) {
    return input.len == 0 || input.data != NULL;
}

static bool valid_output(abc_kdf_input secret, const uint8_t *output, size_t output_len) {
    return secret.data != NULL && secret.len != 0 &&
           output != NULL && output_len != 0 && output_len <= UINT32_C(0x1fffffff);
}

static void encode_counter(uint32_t i, uint8_t counter[4]) {
    counter[0] = (uint8_t)(i >> 24);
    counter[1] = (uint8_t)(i >> 16);
    counter[2] = (uint8_t)(i >> 8);
    counter[3] = (uint8_t)i;
}

static size_t copy_block(uint8_t *output, size_t available, const uint8_t *block, size_t width) {
    const size_t count = available < width ? available : width;
    memcpy(output, block, count);
    return count;
}

static bool digest_update(EVP_MD_CTX *state, abc_kdf_input input) {
    return input.len == 0 || EVP_DigestUpdate(state, input.data, input.len) == 1;
}

static int hash_blocks(const digest_profile *parameters, abc_kdf_input prefix, abc_kdf_input suffix,
                       abc_kdf_input info, uint8_t *output, size_t output_len) {
    EVP_MD *algorithm = EVP_MD_fetch(NULL, parameters->name, NULL);
    EVP_MD_CTX *state = EVP_MD_CTX_new();
    size_t written = 0;
    uint8_t block[EVP_MAX_MD_SIZE];
    if (algorithm != NULL && state != NULL) {
        for (uint32_t i = 1; written < output_len; ++i) {
            uint8_t counter[4];
            unsigned width = 0;
            encode_counter(i, counter);
            if (EVP_DigestInit_ex2(state, algorithm, NULL) != 1 ||
                !digest_update(state, prefix) ||
                EVP_DigestUpdate(state, counter, sizeof(counter)) != 1 ||
                !digest_update(state, suffix) || !digest_update(state, info) ||
                EVP_DigestFinal_ex(state, block, &width) != 1 || width != parameters->width) {
                break;
            }
            written += copy_block(output + written, output_len - written, block, width);
        }
    }
    EVP_MD_CTX_free(state);
    EVP_MD_free(algorithm);
    OPENSSL_cleanse(block, sizeof(block));
    if (written != output_len) {
        OPENSSL_cleanse(output, written);
        return ABC_KDF_PROVIDER_FAILURE;
    }
    return ABC_KDF_OK;
}

static EVP_MAC_CTX *prepare_hmac(const digest_profile *parameters, abc_kdf_input key) {
    EVP_MAC *algorithm = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *state = algorithm != NULL ? EVP_MAC_CTX_new(algorithm) : NULL;
    EVP_MAC_free(algorithm);
    if (state != NULL) {
        OSSL_PARAM options[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)parameters->name, 0),
            OSSL_PARAM_construct_end(),
        };
        if (EVP_MAC_init(state, key.data, key.len, options) != 1) {
            EVP_MAC_CTX_free(state);
            return NULL;
        }
    }
    return state;
}

static bool mac_update(EVP_MAC_CTX *state, abc_kdf_input input) {
    return input.len == 0 || EVP_MAC_update(state, input.data, input.len) == 1;
}

static int hmac_blocks(const digest_profile *parameters, abc_kdf_input key, abc_kdf_input message,
                       abc_kdf_input info, bool tls_expand, uint8_t *output, size_t output_len) {
    EVP_MAC_CTX *state = prepare_hmac(parameters, key);
    if (state == NULL) {
        return ABC_KDF_PROVIDER_FAILURE;
    }
    size_t written = 0;
    size_t width = 0;
    uint8_t block[EVP_MAX_MD_SIZE];
    for (uint32_t i = 1; written < output_len; ++i) {
        if (i != 1 && EVP_MAC_init(state, NULL, 0, NULL) != 1) {
            break;
        }
        bool updated;
        if (tls_expand) {
            const uint8_t counter = (uint8_t)i;
            updated = mac_update(state, (abc_kdf_input){block, width}) &&
                      mac_update(state, info) && EVP_MAC_update(state, &counter, 1) == 1;
        } else {
            uint8_t counter[4];
            encode_counter(i, counter);
            updated = EVP_MAC_update(state, counter, sizeof(counter)) == 1 &&
                      mac_update(state, message) && mac_update(state, info);
        }
        if (!updated || EVP_MAC_final(state, block, &width, sizeof(block)) != 1 ||
            width != parameters->width) {
            break;
        }
        written += copy_block(output + written, output_len - written, block, width);
    }
    EVP_MAC_CTX_free(state);
    OPENSSL_cleanse(block, sizeof(block));
    if (written != output_len) {
        OPENSSL_cleanse(output, written);
        return ABC_KDF_PROVIDER_FAILURE;
    }
    return ABC_KDF_OK;
}

int abc_kdf_counter_hmac(abc_kdf_hash algorithm, abc_kdf_input key, abc_kdf_input fixed_info,
                         uint8_t *output, size_t output_len) {
    const digest_profile *parameters = profile(algorithm);
    if (parameters == NULL || !valid_output(key, output, output_len) || !valid_input(fixed_info)) {
        return ABC_KDF_INVALID_ARGUMENT;
    }
    return hmac_blocks(parameters, key, (abc_kdf_input){0}, fixed_info, false, output, output_len);
}

int abc_kdf_one_step(abc_kdf_hash algorithm, abc_kdf_input secret, abc_kdf_input info,
                     uint8_t *output, size_t output_len) {
    const digest_profile *parameters = profile(algorithm);
    if (parameters == NULL || !valid_output(secret, output, output_len) || !valid_input(info)) {
        return ABC_KDF_INVALID_ARGUMENT;
    }
    return hash_blocks(parameters, (abc_kdf_input){0}, secret, info, output, output_len);
}

int abc_kdf_one_step_hmac(abc_kdf_hash algorithm, abc_kdf_input secret, abc_kdf_input info,
                          abc_kdf_input salt, uint8_t *output, size_t output_len) {
    static const uint8_t zero_salt[136] = {0};
    const digest_profile *parameters = profile(algorithm);
    if (parameters == NULL || !valid_output(secret, output, output_len) ||
        !valid_input(info) || !valid_input(salt)) {
        return ABC_KDF_INVALID_ARGUMENT;
    }
    if (salt.len == 0) {
        salt = (abc_kdf_input){zero_salt, parameters->block_size};
    }
    return hmac_blocks(parameters, salt, secret, info, false, output, output_len);
}

int abc_kdf_x963(abc_kdf_hash algorithm, abc_kdf_input secret, abc_kdf_input shared_info,
                 uint8_t *output, size_t output_len) {
    const digest_profile *parameters = profile(algorithm);
    if (parameters == NULL || !valid_output(secret, output, output_len) || !valid_input(shared_info)) {
        return ABC_KDF_INVALID_ARGUMENT;
    }
    return hash_blocks(parameters, secret, (abc_kdf_input){0}, shared_info, output, output_len);
}

int abc_kdf_tls13_expand_label(abc_kdf_hash algorithm, abc_kdf_input secret,
                               abc_kdf_input label, abc_kdf_input context,
                               uint8_t *output, size_t output_len) {
    static const uint8_t prefix[] = "tls13 ";
    const digest_profile *parameters = profile(algorithm);
    if ((algorithm != ABC_KDF_SHA256 && algorithm != ABC_KDF_SHA384) ||
        !valid_output(secret, output, output_len) || secret.len != parameters->width ||
        output_len > 255 * parameters->width || label.len == 0 || label.len > 249 ||
        !valid_input(label) || context.len > 255 || !valid_input(context)) {
        return ABC_KDF_INVALID_ARGUMENT;
    }
    uint8_t frame[514];
    frame[0] = (uint8_t)(output_len >> 8);
    frame[1] = (uint8_t)output_len;
    frame[2] = (uint8_t)(sizeof(prefix) - 1 + label.len);
    memcpy(frame + 3, prefix, sizeof(prefix) - 1);
    size_t offset = 3 + sizeof(prefix) - 1;
    memcpy(frame + offset, label.data, label.len);
    offset += label.len;
    frame[offset++] = (uint8_t)context.len;
    if (context.len != 0) {
        memcpy(frame + offset, context.data, context.len);
        offset += context.len;
    }
    return hmac_blocks(parameters, secret, (abc_kdf_input){0}, (abc_kdf_input){frame, offset},
                       true, output, output_len);
}

int abc_kdf_kmac(unsigned strength, abc_kdf_input key, abc_kdf_input label, abc_kdf_input context,
                 uint8_t *output, size_t output_len) {
    if ((strength != 128 && strength != 256) || !valid_output(key, output, output_len) ||
        key.len < strength / 8 || !valid_input(label) || !valid_input(context)) {
        return ABC_KDF_INVALID_ARGUMENT;
    }
    const int result = abc_sponge_kmac(strength, 0, (abc_sponge_input){key.data, key.len},
                                      (abc_sponge_input){context.data, context.len},
                                      (abc_sponge_input){label.data, label.len}, output, output_len);
    return result == ABC_SPONGE_OK ? ABC_KDF_OK : ABC_KDF_INVALID_ARGUMENT;
}
