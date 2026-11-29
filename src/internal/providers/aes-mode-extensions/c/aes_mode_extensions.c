#include "aes_mode_extensions.h"

#include <limits.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

enum { BLOCK_BYTES = 16, NONCE_BYTES = 12, TAG_BYTES = 16, FIRST_GMAC = 19 };

#define WIDTHS(mode) "AES-128-" mode, "AES-192-" mode, "AES-256-" mode
static const char *const ciphers[] = {
    WIDTHS("CFB8"), WIDTHS("CFB"), WIDTHS("OFB"),
    WIDTHS("CBC-CTS"), WIDTHS("CBC-CTS"), WIDTHS("CBC-CTS"), WIDTHS("GCM")
};
#undef WIDTHS

static int is_gmac(int profile)
{
    return profile >= FIRST_GMAC && profile <= 21;
}

static int valid_input(abc_aes_mode_extensions_input view)
{
    return view.len == 0 || view.data != NULL;
}

static int valid_output(abc_aes_mode_extensions_output view, size_t bound, size_t *written)
{
    return written != NULL && view.len >= bound && (view.len == 0 || view.data != NULL);
}

static int valid_parameters(int profile, abc_aes_mode_extensions_input key,
    abc_aes_mode_extensions_input iv, abc_aes_mode_extensions_input input)
{
    size_t key_bytes = 16u + 8u * (unsigned)((profile - 1) % 3);
    return key.len == key_bytes && key.data != NULL &&
        iv.len == (is_gmac(profile) ? NONCE_BYTES : BLOCK_BYTES) && iv.data != NULL &&
        valid_input(input);
}

abc_aes_mode_extensions_status abc_aes_mode_extensions_capacity(int profile,
    size_t input_len, size_t *bound)
{
    if (profile < 1 || profile > 21 || input_len > INT_MAX || bound == NULL ||
        (profile >= 4 && profile <= 6 && input_len % BLOCK_BYTES != 0) ||
        (profile >= 10 && profile < FIRST_GMAC && input_len < BLOCK_BYTES)) {
        return ABC_AES_MODE_EXTENSIONS_INVALID;
    }
    *bound = is_gmac(profile) ? TAG_BYTES : input_len;
    return ABC_AES_MODE_EXTENSIONS_OK;
}

static abc_aes_mode_extensions_status crypt(int profile, int encrypt,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output,
    size_t *written)
{
    size_t bound;
    if (is_gmac(profile) ||
        abc_aes_mode_extensions_capacity(profile, input.len, &bound) != ABC_AES_MODE_EXTENSIONS_OK ||
        !valid_parameters(profile, key, iv, input) || !valid_output(output, bound, written)) {
        return ABC_AES_MODE_EXTENSIONS_INVALID;
    }
    if (input.len == 0) {
        *written = 0;
        return ABC_AES_MODE_EXTENSIONS_OK;
    }

    /* CTS is one-shot. The scratch space also preserves caller output if
     * the provider fails and leaves headroom for EVP's buffering rules. */
    size_t scratch_len = bound + EVP_MAX_BLOCK_LENGTH;
    unsigned char *scratch = OPENSSL_malloc(scratch_len);
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, ciphers[profile - 1], NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    abc_aes_mode_extensions_status status = ABC_AES_MODE_EXTENSIONS_PROVIDER_ERROR;
    OSSL_PARAM params[2];
    OSSL_PARAM *settings = NULL;
    char cts_mode[] = "CS1";
    if (profile >= 10) {
        cts_mode[2] = (char)('1' + (profile - 10) / 3);
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE, cts_mode, 0);
        params[1] = OSSL_PARAM_construct_end();
        settings = params;
    }

    int length = 0, tail = 0;
    if (scratch != NULL && cipher != NULL && ctx != NULL &&
        EVP_CipherInit_ex2(ctx, cipher, key.data, iv.data, encrypt, settings) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        EVP_CipherUpdate(ctx, scratch, &length, input.data, (int)input.len) == 1 &&
        length >= 0 && (size_t)length <= bound &&
        EVP_CipherFinal_ex(ctx, scratch + length, &tail) == 1 && tail >= 0 &&
        (size_t)length + (size_t)tail == bound) {
        memcpy(output.data, scratch, bound);
        *written = bound;
        status = ABC_AES_MODE_EXTENSIONS_OK;
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    OPENSSL_clear_free(scratch, scratch_len);
    return status;
}

abc_aes_mode_extensions_status abc_aes_mode_extensions_seal(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return crypt(profile, 1, key, iv, input, output, written);
}

abc_aes_mode_extensions_status abc_aes_mode_extensions_open(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_output output, size_t *written)
{
    return crypt(profile, 0, key, iv, input, output, written);
}

static abc_aes_mode_extensions_status compute_gmac(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, unsigned char tag[TAG_BYTES])
{
    if (!is_gmac(profile) || aad.len > INT_MAX || !valid_parameters(profile, key, nonce, aad)) {
        return ABC_AES_MODE_EXTENSIONS_INVALID;
    }

    char cipher[] = "AES-128-GCM";
    memcpy(cipher, ciphers[profile - 1], sizeof(cipher));
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0),
        OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV, (void *)nonce.data, nonce.len),
        OSSL_PARAM_construct_end()
    };
    EVP_MAC *algorithm = EVP_MAC_fetch(NULL, "GMAC", NULL);
    EVP_MAC_CTX *ctx = algorithm == NULL ? NULL : EVP_MAC_CTX_new(algorithm);
    size_t written = 0;
    int ok = ctx != NULL && EVP_MAC_init(ctx, key.data, key.len, params) == 1 &&
        (aad.len == 0 || EVP_MAC_update(ctx, aad.data, aad.len) == 1) &&
        EVP_MAC_final(ctx, tag, &written, TAG_BYTES) == 1 && written == TAG_BYTES;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(algorithm);
    return ok ? ABC_AES_MODE_EXTENSIONS_OK : ABC_AES_MODE_EXTENSIONS_PROVIDER_ERROR;
}

abc_aes_mode_extensions_status abc_aes_mode_extensions_authenticate(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_output output, size_t *written)
{
    if (!valid_output(output, TAG_BYTES, written)) {
        return ABC_AES_MODE_EXTENSIONS_INVALID;
    }
    unsigned char tag[TAG_BYTES];
    abc_aes_mode_extensions_status status = compute_gmac(profile, key, nonce, aad, tag);
    if (status == ABC_AES_MODE_EXTENSIONS_OK) {
        memcpy(output.data, tag, TAG_BYTES);
        *written = TAG_BYTES;
    }
    OPENSSL_cleanse(tag, sizeof(tag));
    return status;
}

abc_aes_mode_extensions_status abc_aes_mode_extensions_verify(int profile,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input nonce,
    abc_aes_mode_extensions_input aad, abc_aes_mode_extensions_input tag)
{
    if (tag.len != TAG_BYTES || tag.data == NULL) {
        return ABC_AES_MODE_EXTENSIONS_AUTH_FAILED;
    }
    unsigned char expected[TAG_BYTES];
    abc_aes_mode_extensions_status status = compute_gmac(profile, key, nonce, aad, expected);
    if (status == ABC_AES_MODE_EXTENSIONS_INVALID) {
        status = ABC_AES_MODE_EXTENSIONS_AUTH_FAILED;
    }
    if (status == ABC_AES_MODE_EXTENSIONS_OK && CRYPTO_memcmp(expected, tag.data, TAG_BYTES) != 0) {
        status = ABC_AES_MODE_EXTENSIONS_AUTH_FAILED;
    }
    OPENSSL_cleanse(expected, sizeof(expected));
    return status;
}

const char *abc_aes_mode_extensions_provider(void)
{
    return OpenSSL_version(OPENSSL_VERSION);
}
