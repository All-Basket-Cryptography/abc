#include "signature_verification.h"

#include <stdint.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>

struct verification_profile {
    const char *digest;
    const char *curve;
    unsigned int width;
    int rsa_padding;
};

static const struct verification_profile profiles[] = {
    {"SHA256", NULL, 256, RSA_PKCS1_PADDING},
    {"SHA384", NULL, 256, RSA_PKCS1_PADDING},
    {"SHA512", NULL, 256, RSA_PKCS1_PADDING},
    {"SHA256", NULL, 256, RSA_PKCS1_PSS_PADDING},
    {"SHA384", NULL, 256, RSA_PKCS1_PSS_PADDING},
    {"SHA512", NULL, 256, RSA_PKCS1_PSS_PADDING},
    {"SHA256", NULL, 384, RSA_PKCS1_PADDING},
    {"SHA384", NULL, 384, RSA_PKCS1_PADDING},
    {"SHA512", NULL, 384, RSA_PKCS1_PADDING},
    {"SHA256", NULL, 384, RSA_PKCS1_PSS_PADDING},
    {"SHA384", NULL, 384, RSA_PKCS1_PSS_PADDING},
    {"SHA512", NULL, 384, RSA_PKCS1_PSS_PADDING},
    {"SHA256", NULL, 512, RSA_PKCS1_PADDING},
    {"SHA512", NULL, 512, RSA_PKCS1_PSS_PADDING},
    {"SHA256", "secp384r1", 48, 0},
    {"SHA384", "secp384r1", 48, 0},
    {"SHA512", "secp384r1", 48, 0},
    {"SHA512", "secp521r1", 66, 0},
    {"SHA256", "secp256k1", 32, 0},
    {"SHA384", "prime256v1", 32, 0},
};

static EVP_PKEY *import_public_key(const char *type, OSSL_PARAM_BLD *builder)
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    OSSL_PARAM *parameters = OSSL_PARAM_BLD_to_param(builder);
    EVP_PKEY *key = NULL;
    if (context == NULL || parameters == NULL ||
        EVP_PKEY_fromdata_init(context) != 1 ||
        EVP_PKEY_fromdata(context, &key, EVP_PKEY_PUBLIC_KEY, parameters) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    OSSL_PARAM_free(parameters);
    EVP_PKEY_CTX_free(context);
    return key;
}

static EVP_PKEY *rsa_public_key(abc_signature_verification_input modulus)
{
    EVP_PKEY *key = NULL;
    BIGNUM *n = BN_bin2bn(modulus.data, (int)modulus.len, NULL);
    BIGNUM *e = BN_new();
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    if (n != NULL && e != NULL && builder != NULL && BN_set_word(e, 65537) == 1 &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e) == 1) {
        key = import_public_key("RSA", builder);
    }
    OSSL_PARAM_BLD_free(builder);
    BN_free(e);
    BN_free(n);
    return key;
}

static EVP_PKEY *ec_public_key(
    const char *curve,
    abc_signature_verification_input point)
{
    EVP_PKEY *key = NULL;
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    if (builder != NULL &&
        OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, curve, 0) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, point.data, point.len) == 1) {
        key = import_public_key("EC", builder);
    }
    OSSL_PARAM_BLD_free(builder);
    if (key != NULL) {
        EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        if (context == NULL || EVP_PKEY_public_check(context) != 1) {
            EVP_PKEY_free(key);
            key = NULL;
        }
        EVP_PKEY_CTX_free(context);
    }
    return key;
}

static int ecdsa_der(
    const unsigned char *raw,
    int width,
    unsigned char *der,
    size_t capacity)
{
    int length = 0;
    ECDSA_SIG *signature = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(raw, width, NULL);
    BIGNUM *s = BN_bin2bn(raw + width, width, NULL);
    if (signature != NULL && r != NULL && s != NULL &&
        !BN_is_zero(r) && !BN_is_zero(s) && ECDSA_SIG_set0(signature, r, s) == 1) {
        r = NULL;
        s = NULL;
        int encoded_length = i2d_ECDSA_SIG(signature, NULL);
        if (encoded_length > 0 && (size_t)encoded_length <= capacity) {
            unsigned char *cursor = der;
            if (i2d_ECDSA_SIG(signature, &cursor) == encoded_length) {
                length = encoded_length;
            }
        }
    }
    ECDSA_SIG_free(signature);
    BN_free(s);
    BN_free(r);
    return length;
}

static int verify(EVP_PKEY *key, const struct verification_profile *profile,
                  abc_signature_verification_input message,
                  abc_signature_verification_input signature)
{
    if (key == NULL) {
        return 0;
    }
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    EVP_PKEY_CTX *key_context = NULL;
    int valid = 0;
    if (context != NULL &&
        EVP_DigestVerifyInit_ex(context, &key_context, profile->digest, NULL, NULL, key, NULL) == 1 &&
        (profile->rsa_padding == 0 ||
         EVP_PKEY_CTX_set_rsa_padding(key_context, profile->rsa_padding) == 1) &&
        (profile->rsa_padding != RSA_PKCS1_PSS_PADDING ||
         (EVP_PKEY_CTX_set_rsa_pss_saltlen(key_context, RSA_PSS_SALTLEN_DIGEST) == 1 &&
          EVP_PKEY_CTX_set_rsa_mgf1_md_name(key_context, profile->digest, NULL) == 1))) {
        static const unsigned char empty_message = 0;
        const unsigned char *data = message.len == 0 ? &empty_message : message.data;
        valid = EVP_DigestVerify(context, signature.data, signature.len, data, message.len) == 1;
    }
    EVP_MD_CTX_free(context);
    return valid;
}

static int verify_public_key(
    const struct verification_profile *parameters,
    abc_signature_verification_input public_key,
    abc_signature_verification_input message,
    abc_signature_verification_input signature)
{
    size_t width = parameters->width;
    EVP_PKEY *key;
    /* P-521 is the largest profile: two integers of 66 bytes plus DER framing. */
    unsigned char der[2 * 66 + 9];
    if (parameters->curve == NULL) {
        if (public_key.len != width || signature.len != width ||
            (public_key.data[0] & 0x80) == 0 ||
            (public_key.data[width - 1] & 1) == 0 ||
            memcmp(signature.data, public_key.data, width) >= 0) {
            return 0;
        }
        key = rsa_public_key(public_key);
    } else {
        if (public_key.len != 1 + 2 * width || public_key.data[0] != 4 ||
            signature.len != 2 * width) {
            return 0;
        }
        int length = ecdsa_der(signature.data, (int)width, der, sizeof(der));
        if (length == 0) {
            return 0;
        }
        signature.data = der;
        signature.len = (size_t)length;
        key = ec_public_key(parameters->curve, public_key);
    }
    int valid = verify(key, parameters, message, signature);
    EVP_PKEY_free(key);
    return valid;
}

int abc_signature_verification_verify(
    int profile,
    abc_signature_verification_input public_key,
    abc_signature_verification_input message,
    abc_signature_verification_input signature)
{
    if (profile <= 0 || (size_t)profile > sizeof(profiles) / sizeof(profiles[0]) ||
        public_key.data == NULL || signature.data == NULL ||
        (message.len != 0 && message.data == NULL) || message.len > INT32_MAX) {
        return 0;
    }
    const int marked = ERR_set_mark();
    int valid = verify_public_key(&profiles[profile - 1], public_key, message, signature);
    if (marked) {
        (void)ERR_pop_to_mark();
    } else {
        ERR_clear_error();
    }
    return valid;
}
