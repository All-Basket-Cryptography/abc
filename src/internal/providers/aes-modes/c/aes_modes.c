#include "aes_modes.h"

#include <limits.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

enum mode { CBC, CTR, CMAC, SIV, KW, KWP, XTS };

static enum mode group(int profile) {
    return profile >= 19 ? XTS : (enum mode)((profile - 1) / 3);
}

static unsigned aes_bytes(int profile) {
    if (profile >= 19) {
        return profile == 19 ? 16u : 32u;
    }
    return 16u + 8u * (unsigned)((profile - 1) % 3);
}

abc_aes_modes_status abc_aes_modes_capacity(int profile, int opening, size_t n, size_t *bound) {
    if (profile < 1 || profile > 20 || (opening != 0 && opening != 1) ||
            bound == NULL || n > INT_MAX - 32u) {
        return ABC_AES_MODES_INVALID;
    }
    switch (group(profile)) {
        case CBC:
            if (n == 0 || n % 16u != 0) return ABC_AES_MODES_INVALID;
            *bound = n;
            break;
        case CTR:
            *bound = n;
            break;
        case CMAC:
            if (opening) return ABC_AES_MODES_INVALID;
            *bound = 16;
            break;
        case SIV:
            if (opening && n < 16) return ABC_AES_MODES_AUTH_FAILED;
            *bound = opening ? n - 16 : n + 16;
            break;
        case KW:
            if (n % 8u != 0 || n < (opening ? 24u : 16u)) {
                return opening ? ABC_AES_MODES_AUTH_FAILED : ABC_AES_MODES_INVALID;
            }
            *bound = opening ? n - 8 : n + 8;
            break;
        case KWP:
            if (opening) {
                if (n < 16 || n % 8u != 0) return ABC_AES_MODES_AUTH_FAILED;
                *bound = n - 8;
            } else {
                if (n == 0) return ABC_AES_MODES_INVALID;
                *bound = ((n + 7) / 8) * 8 + 8;
            }
            break;
        case XTS:
            if (n < 16 || n > (1u << 24)) return ABC_AES_MODES_INVALID;
            *bound = n;
            break;
    }
    return ABC_AES_MODES_OK;
}

static int readable(abc_aes_modes_input input) {
    return input.len == 0 || input.data != NULL;
}

static int counter_fits(const unsigned char counter[16], size_t length) {
    if (length == 0) return 1;
    size_t carry = (length - 1) / 16;
    for (size_t byte = 16; byte > 0; --byte) {
        carry = (carry >> 8) + ((carry & 0xffu) + counter[byte - 1] > 0xffu);
    }
    return carry == 0;
}

static const EVP_CIPHER *select_cipher(enum mode mode, unsigned bytes) {
    switch (mode) {
        case CBC:
            return bytes == 16 ? EVP_aes_128_cbc() : bytes == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
        case CTR:
            return bytes == 16 ? EVP_aes_128_ctr() : bytes == 24 ? EVP_aes_192_ctr() : EVP_aes_256_ctr();
        case KW:
            return bytes == 16 ? EVP_aes_128_wrap() : bytes == 24 ? EVP_aes_192_wrap() : EVP_aes_256_wrap();
        case KWP:
            return bytes == 16 ? EVP_aes_128_wrap_pad() : bytes == 24 ? EVP_aes_192_wrap_pad() : EVP_aes_256_wrap_pad();
        case XTS:
            return bytes == 16 ? EVP_aes_128_xts() : EVP_aes_256_xts();
        default:
            return NULL;
    }
}

static abc_aes_modes_status cipher_apply(enum mode mode, unsigned aes_size, int opening,
        const unsigned char *key, const unsigned char *iv, abc_aes_modes_input input,
        unsigned char *out, size_t *written) {
    const EVP_CIPHER *cipher = select_cipher(mode, aes_size);
    EVP_CIPHER_CTX *state = EVP_CIPHER_CTX_new();
    if (state == NULL || cipher == NULL) {
        EVP_CIPHER_CTX_free(state);
        return ABC_AES_MODES_PROVIDER_ERROR;
    }
    const int wrapping = mode == KW || mode == KWP;
    if (wrapping) EVP_CIPHER_CTX_set_flags(state, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    abc_aes_modes_status status = ABC_AES_MODES_PROVIDER_ERROR;
    if (EVP_CipherInit_ex(state, cipher, NULL, key, iv, !opening) != 1 ||
            EVP_CIPHER_CTX_set_padding(state, 0) != 1) {
        goto done;
    }

    int moved = 0;
    int tail = 0;
    if ((input.len != 0 && EVP_CipherUpdate(state, out, &moved, input.data, (int)input.len) != 1) ||
            EVP_CipherFinal_ex(state, out + moved, &tail) != 1) {
        status = wrapping && opening ? ABC_AES_MODES_AUTH_FAILED : ABC_AES_MODES_PROVIDER_ERROR;
        goto done;
    }
    *written = (size_t)moved + (size_t)tail;
    status = ABC_AES_MODES_OK;
done:
    EVP_CIPHER_CTX_free(state);
    return status;
}

static EVP_MAC_CTX *new_cmac(void) {
    EVP_MAC *algorithm = EVP_MAC_fetch(NULL, "CMAC", NULL);
    if (algorithm == NULL) return NULL;
    EVP_MAC_CTX *state = EVP_MAC_CTX_new(algorithm);
    EVP_MAC_free(algorithm);
    return state;
}

static int cmac(EVP_MAC_CTX *state, abc_aes_modes_input key, abc_aes_modes_input head,
        abc_aes_modes_input tail, unsigned char output[16]) {
    char cipher[] = "AES-128-CBC";
    if (key.len == 24) memcpy(cipher, "AES-192-CBC", sizeof cipher);
    if (key.len == 32) memcpy(cipher, "AES-256-CBC", sizeof cipher);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0),
        OSSL_PARAM_construct_end()
    };
    size_t written;
    return EVP_MAC_init(state, key.data, key.len, params) == 1 &&
        (head.len == 0 || EVP_MAC_update(state, head.data, head.len) == 1) &&
        (tail.len == 0 || EVP_MAC_update(state, tail.data, tail.len) == 1) &&
        EVP_MAC_final(state, output, &written, 16) == 1 && written == 16;
}

static void double_block(unsigned char block[16]) {
    const unsigned char high = block[0] >> 7;
    for (size_t i = 0; i < 15; ++i) {
        block[i] = (unsigned char)((block[i] << 1) | (block[i + 1] >> 7));
    }
    block[15] = (unsigned char)((block[15] << 1) ^ (0x87u & (0u - high)));
}

static int s2v(abc_aes_modes_input key, abc_aes_modes_input aad,
        abc_aes_modes_input plaintext, unsigned char tag[16]) {
    EVP_MAC_CTX *state = new_cmac();
    if (state == NULL) return 0;
    unsigned char zero[16] = {0};
    unsigned char d[16] = {0};
    unsigned char last[16] = {0};
    int good = cmac(state, key, (abc_aes_modes_input){zero, 16}, (abc_aes_modes_input){0}, d) &&
        cmac(state, key, aad, (abc_aes_modes_input){0}, last);
    if (good) {
        double_block(d);
        for (size_t i = 0; i < 16; ++i) d[i] ^= last[i];
        abc_aes_modes_input prefix = {0};
        if (plaintext.len >= 16) {
            prefix = (abc_aes_modes_input){plaintext.data, plaintext.len - 16};
            memcpy(last, plaintext.data + prefix.len, 16);
        } else {
            memset(last, 0, 16);
            if (plaintext.len > 0) memcpy(last, plaintext.data, plaintext.len);
            last[plaintext.len] = 0x80;
            double_block(d);
        }
        for (size_t i = 0; i < 16; ++i) last[i] ^= d[i];
        good = cmac(state, key, prefix, (abc_aes_modes_input){last, 16}, tag);
    }
    OPENSSL_cleanse(d, sizeof d);
    OPENSSL_cleanse(last, sizeof last);
    EVP_MAC_CTX_free(state);
    return good;
}

static abc_aes_modes_status siv_apply(unsigned aes_size, int opening,
        abc_aes_modes_input key, abc_aes_modes_input aad, abc_aes_modes_input input,
        unsigned char *scratch, size_t *written) {
    abc_aes_modes_input mac_key = {key.data, aes_size};
    unsigned char tag[16] = {0};
    unsigned char counter[16] = {0};
    abc_aes_modes_status status = ABC_AES_MODES_PROVIDER_ERROR;
    if (opening) {
        memcpy(counter, input.data, 16);
    } else {
        if (!s2v(mac_key, aad, input, tag)) goto done;
        memcpy(scratch, tag, 16);
        memcpy(counter, tag, 16);
    }
    counter[8] &= 0x7f;
    counter[12] &= 0x7f;
    abc_aes_modes_input payload = opening ? (abc_aes_modes_input){input.data + 16, input.len - 16} : input;
    unsigned char *result = opening ? scratch : scratch + 16;
    size_t payload_written;
    status = cipher_apply(CTR, aes_size, 0, key.data + aes_size, counter, payload, result, &payload_written);
    if (status != ABC_AES_MODES_OK) goto done;
    if (opening) {
        if (!s2v(mac_key, aad, (abc_aes_modes_input){scratch, payload_written}, tag)) {
            status = ABC_AES_MODES_PROVIDER_ERROR;
            goto done;
        }
        if (CRYPTO_memcmp(input.data, tag, 16) != 0) {
            status = ABC_AES_MODES_AUTH_FAILED;
            goto done;
        }
    }
    *written = opening ? payload_written : payload_written + 16;
done:
    OPENSSL_cleanse(tag, sizeof tag);
    OPENSSL_cleanse(counter, sizeof counter);
    return status;
}

static abc_aes_modes_status apply(int profile, int opening, abc_aes_modes_input key,
        abc_aes_modes_input context, abc_aes_modes_input input, abc_aes_modes_output out,
        size_t *written) {
    if (profile < 1 || profile > 20 || written == NULL || !readable(key) ||
            !readable(context) || !readable(input) || (out.len != 0 && out.data == NULL)) {
        return ABC_AES_MODES_INVALID;
    }
    const enum mode mode = group(profile);
    const unsigned aes_size = aes_bytes(profile);
    const size_t key_len = mode == SIV || mode == XTS ? 2u * aes_size : aes_size;
    const int has_iv = mode == CBC || mode == CTR || mode == XTS;
    if (key.len != key_len || (mode != SIV && context.len != (has_iv ? 16u : 0u)) ||
            context.len > INT_MAX - 32u) {
        return ABC_AES_MODES_INVALID;
    }
    if ((mode == CTR && !counter_fits(context.data, input.len)) ||
            (mode == XTS && CRYPTO_memcmp(key.data, key.data + aes_size, aes_size) == 0)) {
        return ABC_AES_MODES_INVALID;
    }
    size_t bound;
    abc_aes_modes_status status = abc_aes_modes_capacity(profile, opening, input.len, &bound);
    if (status != ABC_AES_MODES_OK) return status;
    if (out.len < bound) return ABC_AES_MODES_INVALID;

    // EVP can write a block past the logical payload during finalization.
    // Private storage keeps the caller's output unchanged on every failure.
    unsigned char local[512];
    const size_t scratch_len = bound + 32;
    unsigned char *scratch = scratch_len <= sizeof local ? local : OPENSSL_malloc(scratch_len);
    if (scratch == NULL) return ABC_AES_MODES_PROVIDER_ERROR;
    size_t actual = 0;
    switch (mode) {
        case CMAC: {
            EVP_MAC_CTX *state = new_cmac();
            status = state != NULL && cmac(state, key, input, (abc_aes_modes_input){0}, scratch)
                ? ABC_AES_MODES_OK : ABC_AES_MODES_PROVIDER_ERROR;
            EVP_MAC_CTX_free(state);
            actual = 16;
            break;
        }
        case SIV:
            status = siv_apply(aes_size, opening, key, context, input, scratch, &actual);
            break;
        default:
            status = cipher_apply(mode, aes_size, opening, key.data, has_iv ? context.data : NULL,
                                  input, scratch, &actual);
            break;
    }
    if (status == ABC_AES_MODES_OK) {
        if (actual > bound || (actual != bound && !(mode == KWP && opening))) {
            status = ABC_AES_MODES_PROVIDER_ERROR;
        } else {
            if (actual != 0) memcpy(out.data, scratch, actual);
            *written = actual;
        }
    }
    if (scratch == local) {
        OPENSSL_cleanse(local, scratch_len);
    } else {
        OPENSSL_clear_free(scratch, scratch_len);
    }
    return status;
}

abc_aes_modes_status abc_aes_modes_seal(int profile, abc_aes_modes_input key,
        abc_aes_modes_input context, abc_aes_modes_input input, abc_aes_modes_output out,
        size_t *written) {
    return apply(profile, 0, key, context, input, out, written);
}

abc_aes_modes_status abc_aes_modes_open(int profile, abc_aes_modes_input key,
        abc_aes_modes_input context, abc_aes_modes_input input, abc_aes_modes_output out,
        size_t *written) {
    return apply(profile, 1, key, context, input, out, written);
}

const char *abc_aes_modes_provider(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}
