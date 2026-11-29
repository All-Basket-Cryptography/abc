#include "interop.h"

#include "../../../../crypto/hash/keccak-p1600/impl/c/abc_keccak_p1600_c.h"

#include <limits.h>
#include <stdbool.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

typedef struct {
    const char *digest;
    size_t width;
} profile_digest;

static const profile_digest profiles[] = {
    {NULL, 0},
    {"SHA1", 20}, {"SM3", 32}, {"RIPEMD160", 20}, {NULL, 32},
    {"SHA1", 20}, {"SM3", 32}, {"RIPEMD160", 20}, {"SHA224", 28},
    {"SHA512-224", 28}, {"SHA512-256", 32}, {"SHA3-224", 28}, {"SHA3-384", 48},
    {"SHA1", 20}, {"SHA1", 20}, {"SHA256", 32}, {"SHA512", 64},
    {"SHA1", 20}, {"SHA3-256", 32}, {"SHA3-512", 64}, {"SM3", 32},
};

static const profile_digest *find_profile(int profile) {
    if (profile < 1 || (size_t)profile >= sizeof(profiles) / sizeof(*profiles)) {
        return NULL;
    }
    return &profiles[profile];
}

size_t abc_interop_size(int profile, size_t requested) {
    const profile_digest *spec = find_profile(profile);
    if (!spec) return SIZE_MAX;
    if (profile <= 12) return requested == 0 ? spec->width : SIZE_MAX;
    if (profile <= 16) return requested >= 6 && requested <= 8 ? requested : SIZE_MAX;
    if (profile == 17) return requested > 0 && requested <= INT_MAX ? requested : SIZE_MAX;
    return requested <= 255 * spec->width ? requested : SIZE_MAX;
}

static bool valid_input(abc_interop_input bytes) {
    return bytes.len <= INT_MAX && (bytes.len == 0 || bytes.data != NULL);
}

static const unsigned char *non_null(abc_interop_input bytes) {
    static const unsigned char empty;
    return bytes.data ? bytes.data : &empty;
}

static uint64_t load_le(const unsigned char *bytes) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static void keccak256(abc_interop_input input, unsigned char *output) {
    uint64_t lanes[ABC_KECCAK_C_LANES] = {0};
    const size_t rate = ABC_KECCAK_C_RATE;
    while (input.len >= rate) {
        for (size_t lane = 0; lane < rate / 8; ++lane) {
            lanes[lane] ^= load_le(input.data + 8 * lane);
        }
        abc_keccak_p1600_c_permute(lanes);
        input.data += rate;
        input.len -= rate;
    }
    for (size_t i = 0; i < input.len; ++i) {
        lanes[i / 8] ^= (uint64_t)input.data[i] << (8 * (i % 8));
    }
    lanes[input.len / 8] ^= UINT64_C(1) << (8 * (input.len % 8));
    lanes[rate / 8 - 1] ^= UINT64_C(1) << 63;
    abc_keccak_p1600_c_permute(lanes);
    for (size_t i = 0; i < 32; ++i) {
        output[i] = (unsigned char)(lanes[i / 8] >> (8 * (i % 8)));
    }
    OPENSSL_cleanse(lanes, sizeof(lanes));
}

static EVP_MAC_CTX *start_hmac(const profile_digest *spec, abc_interop_input key) {
    EVP_MAC *algorithm = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!algorithm) return NULL;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(algorithm);
    EVP_MAC_free(algorithm);
    if (!ctx) return NULL;

    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)spec->digest, 0),
        OSSL_PARAM_construct_end(),
    };
    if (!EVP_MAC_init(ctx, non_null(key), key.len, parameters)) {
        EVP_MAC_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static bool finalize_hmac(EVP_MAC_CTX *ctx, const profile_digest *spec, unsigned char *digest) {
    size_t written = 0;
    return EVP_MAC_final(ctx, digest, &written, spec->width) && written == spec->width;
}

static bool hmac(const profile_digest *spec, abc_interop_input key,
                 abc_interop_input input, unsigned char *output) {
    EVP_MAC_CTX *ctx = start_hmac(spec, key);
    if (!ctx) return false;
    bool ok = EVP_MAC_update(ctx, non_null(input), input.len) && finalize_hmac(ctx, spec, output);
    EVP_MAC_CTX_free(ctx);
    return ok;
}

static bool otp(const profile_digest *spec, abc_interop_input key, uint64_t counter,
                size_t digits, unsigned char *output) {
    unsigned char moving[8];
    for (unsigned i = 0; i < sizeof(moving); ++i) moving[i] = (unsigned char)(counter >> (56 - 8 * i));
    unsigned char tag[EVP_MAX_MD_SIZE];
    bool ok = hmac(spec, key, (abc_interop_input){moving, sizeof(moving)}, tag);
    if (ok) {
        size_t offset = tag[spec->width - 1] & 15U;
        uint32_t value = (uint32_t)(tag[offset] & 127U) << 24
            | (uint32_t)tag[offset + 1] << 16
            | (uint32_t)tag[offset + 2] << 8
            | (uint32_t)tag[offset + 3];
        for (size_t i = digits; i != 0; --i) {
            output[i - 1] = (unsigned char)('0' + (value % 10));
            value /= 10;
        }
    }
    OPENSSL_cleanse(tag, sizeof(tag));
    return ok;
}

static bool hkdf(const profile_digest *spec, abc_interop_input key, abc_interop_input salt,
                 abc_interop_input info, unsigned char *output, size_t size) {
    if (size == 0) return true;
    unsigned char prk[EVP_MAX_MD_SIZE] = {0};
    unsigned char previous[EVP_MAX_MD_SIZE];
    bool ok = hmac(spec, salt.len ? salt : (abc_interop_input){prk, spec->width}, key, prk);
    EVP_MAC_CTX *ctx = ok ? start_hmac(spec, (abc_interop_input){prk, spec->width}) : NULL;
    ok = ctx != NULL;
    size_t offset = 0;
    for (unsigned counter = 1; ok && offset < size; ++counter) {
        const unsigned char encoded = (unsigned char)counter;
        if (counter != 1) {
            ok = EVP_MAC_init(ctx, NULL, 0, NULL) != 0
                && EVP_MAC_update(ctx, previous, spec->width) != 0;
        }
        ok = ok && EVP_MAC_update(ctx, non_null(info), info.len)
            && EVP_MAC_update(ctx, &encoded, 1) && finalize_hmac(ctx, spec, previous);
        if (ok) {
            size_t remaining = size - offset;
            size_t take = remaining < spec->width ? remaining : spec->width;
            memcpy(output + offset, previous, take);
            offset += take;
        }
    }
    EVP_MAC_CTX_free(ctx);
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(previous, sizeof(previous));
    return ok;
}

static bool valid_arguments(int profile, abc_interop_input key, abc_interop_input input,
                            abc_interop_input context, uint64_t factor) {
    if (!valid_input(key) || !valid_input(input) || !valid_input(context)) return false;
    if (profile <= 4) return key.len == 0 && context.len == 0 && factor == 0;
    if (profile <= 12) return context.len == 0 && factor == 0;
    if (profile <= 16) return key.len >= 16 && input.len == 0 && context.len == 0;
    if (profile == 17) return context.len == 0 && factor > 0 && factor <= INT_MAX;
    return factor == 0;
}

size_t abc_interop_capacity(int profile, abc_interop_input key, abc_interop_input input,
    abc_interop_input context, uint64_t factor, size_t requested) {
    size_t size = abc_interop_size(profile, requested);
    return size != SIZE_MAX && valid_arguments(profile, key, input, context, factor) ? size : SIZE_MAX;
}

abc_interop_status abc_interop_run(int profile, abc_interop_input key,
    abc_interop_input input, abc_interop_input context, uint64_t factor,
    size_t size, abc_interop_output output) {
    const profile_digest *spec = find_profile(profile);
    size_t expected = abc_interop_capacity(profile, key, input, context, factor, size);
    if (!spec || expected == SIZE_MAX || output.len != expected
        || (output.len != 0 && !output.data)) return ABC_INTEROP_INVALID;

    unsigned char local[EVP_MAX_MD_SIZE];
    unsigned char *result = expected <= sizeof(local) ? local : OPENSSL_malloc(expected);
    if (!result) return ABC_INTEROP_PROVIDER_ERROR;

    bool ok;
    if (profile == 4) {
        keccak256(input, result);
        ok = true;
    } else if (profile <= 3) {
        size_t written = 0;
        ok = EVP_Q_digest(NULL, spec->digest, NULL, non_null(input), input.len, result, &written)
            && written == expected;
    } else if (profile <= 12) {
        ok = hmac(spec, key, input, result);
    } else if (profile <= 16) {
        ok = otp(spec, key, profile == 13 ? factor : factor / 30, size, result);
    } else if (profile == 17) {
        ok = PKCS5_PBKDF2_HMAC((const char *)non_null(key), (int)key.len,
            non_null(input), (int)input.len, (int)factor, EVP_sha1(), (int)expected, result) != 0;
    } else {
        ok = hkdf(spec, key, input, context, result, size);
    }
    if (ok && expected) memcpy(output.data, result, expected);
    if (result == local) OPENSSL_cleanse(local, sizeof(local));
    else OPENSSL_clear_free(result, expected);
    return ok ? ABC_INTEROP_OK : ABC_INTEROP_PROVIDER_ERROR;
}

const char *abc_interop_provider(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}
