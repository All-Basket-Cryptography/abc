#include "extended.h"
#include "../../../../crypto/hash/sha224/impl/c/sha224.h"
#include "../../../../crypto/hash/sha384/impl/c/sha384.h"
#include "../../../../crypto/hash/sha512-224/impl/c/sha512_224.h"
#include "../../../../crypto/hash/sha512-256/impl/c/sha512_256.h"
#include "../../../../crypto/hash/sha3-224/impl/c/sha3_224.h"
#include "../../../../crypto/hash/sha3-384/impl/c/sha3_384.h"
#include "../../../../crypto/hash/sha3-512/impl/c/sha3_512.h"
#include "../../../../crypto/hash/shake128/impl/c/shake128.h"
#include "../../../../crypto/hash/blake2s/impl/c/blake2s.h"
#include "../../../../crypto/mac/hmac-sha384/impl/c/hmac_sha384.h"
#include "../../../../crypto/mac/hmac-sha512/impl/c/hmac_sha512.h"
#include "../../../../crypto/mac/hmac-sha3-256/impl/c/hmac_sha3_256.h"
#include "../../../../crypto/mac/hmac-sha3-512/impl/c/hmac_sha3_512.h"
#include "../../../../crypto/kdf/hkdf-sha384/impl/c/hkdf_sha384.h"
#include "../../../../crypto/kdf/hkdf-sha512/impl/c/hkdf_sha512.h"
#include "../../../../crypto/kdf/pbkdf2-hmac-sha384/impl/c/pbkdf2_hmac_sha384.h"
#include "../../../../crypto/kdf/pbkdf2-hmac-sha512/impl/c/pbkdf2_hmac_sha512.h"
#include "../../../../crypto/cipher/aes128/impl/c/aes128.h"
#include "../../../../crypto/cipher/aes192/impl/c/aes192.h"
#include "../../../../crypto/aead/aes128-gcm/impl/c/aes128_gcm.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { FIELDS = 11, MAX_RECORD = 8 * 1024 * 1024 };

static int hex_digit(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    return ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
}

static int decode(const char *value, abc_ext_bytes *output) {
    size_t chars = strlen(value);
    if (chars % 2 != 0) {
        return 0;
    }
    unsigned char *bytes = malloc(chars / 2 + 1);
    if (bytes == NULL) {
        return 0;
    }
    for (size_t i = 0; i < chars / 2; ++i) {
        int high = hex_digit(value[2 * i]);
        int low = hex_digit(value[2 * i + 1]);
        if (high < 0 || low < 0) {
            free(bytes);
            return 0;
        }
        bytes[i] = (unsigned char)(high * 16 + low);
    }
    *output = (abc_ext_bytes){bytes, chars / 2};
    return 1;
}

static int numeric(const char *value, size_t *output) {
    if (*value == '\0') {
        *output = 0;
        return 1;
    }
    if (*value < '0' || *value > '9') {
        return 0;
    }
    char *end;
    errno = 0;
    unsigned long long number = strtoull(value, &end, 10);
    if (errno == ERANGE || *end != '\0' || number > SIZE_MAX) {
        return 0;
    }
    *output = (size_t)number;
    return 1;
}

static int split(char *line, const char *fields[FIELDS]) {
    for (unsigned index = 0; index < FIELDS; ++index) {
        fields[index] = line;
        char *sep = strchr(line, '|');
        if (index == FIELDS - 1 || sep == NULL) {
            return index == FIELDS - 1 && sep == NULL;
        }
        *sep = '\0';
        line = sep + 1;
    }
    return 0;
}

static abc_ext_status execute(abc_ext_profile profile, const char *operation, const abc_ext_bytes fields[6],
                              size_t iterations, abc_ext_output output) {
    abc_ext_bytes key = fields[0], data = fields[1], salt = fields[2], info = fields[3], nonce = fields[4], aad = fields[5];
    switch (profile) {
    case ABC_EXT_SHA224:
        if (strcmp(operation, "hash") == 0) return abc_sha224_digest(data, output);
        break;
    case ABC_EXT_SHA384:
        if (strcmp(operation, "hash") == 0) return abc_sha384_digest(data, output);
        break;
    case ABC_EXT_SHA512_224:
        if (strcmp(operation, "hash") == 0) return abc_sha512_224_digest(data, output);
        break;
    case ABC_EXT_SHA512_256:
        if (strcmp(operation, "hash") == 0) return abc_sha512_256_digest(data, output);
        break;
    case ABC_EXT_SHA3_224:
        if (strcmp(operation, "hash") == 0) return abc_sha3_224_digest(data, output);
        break;
    case ABC_EXT_SHA3_384:
        if (strcmp(operation, "hash") == 0) return abc_sha3_384_digest(data, output);
        break;
    case ABC_EXT_SHA3_512:
        if (strcmp(operation, "hash") == 0) return abc_sha3_512_digest(data, output);
        break;
    case ABC_EXT_SHAKE128:
        if (strcmp(operation, "hash") == 0) return abc_shake128_digest(data, output);
        break;
    case ABC_EXT_BLAKE2S:
        if (strcmp(operation, "hash") == 0) return abc_blake2s_digest(data, output);
        break;
    case ABC_EXT_HMAC_SHA384:
        if (strcmp(operation, "mac") == 0) return abc_hmac_sha384_authenticate(key, data, output);
        break;
    case ABC_EXT_HMAC_SHA512:
        if (strcmp(operation, "mac") == 0) return abc_hmac_sha512_authenticate(key, data, output);
        break;
    case ABC_EXT_HMAC_SHA3_256:
        if (strcmp(operation, "mac") == 0) return abc_hmac_sha3_256_authenticate(key, data, output);
        break;
    case ABC_EXT_HMAC_SHA3_512:
        if (strcmp(operation, "mac") == 0) return abc_hmac_sha3_512_authenticate(key, data, output);
        break;
    case ABC_EXT_HKDF_SHA384:
        if (strcmp(operation, "derive") == 0) return abc_hkdf_sha384_derive(key, salt, info, output);
        break;
    case ABC_EXT_HKDF_SHA512:
        if (strcmp(operation, "derive") == 0) return abc_hkdf_sha512_derive(key, salt, info, output);
        break;
    case ABC_EXT_PBKDF2_SHA384:
        if (strcmp(operation, "derive") == 0) return abc_pbkdf2_hmac_sha384_derive(key, salt, iterations, output);
        break;
    case ABC_EXT_PBKDF2_SHA512:
        if (strcmp(operation, "derive") == 0) return abc_pbkdf2_hmac_sha512_derive(key, salt, iterations, output);
        break;
    case ABC_EXT_AES128:
        if (strcmp(operation, "encrypt") == 0) return abc_aes128_encrypt(key, data, output);
        if (strcmp(operation, "decrypt") == 0) return abc_aes128_decrypt(key, data, output);
        break;
    case ABC_EXT_AES192:
        if (strcmp(operation, "encrypt") == 0) return abc_aes192_encrypt(key, data, output);
        if (strcmp(operation, "decrypt") == 0) return abc_aes192_decrypt(key, data, output);
        break;
    case ABC_EXT_AES128_GCM:
        if (strcmp(operation, "seal") == 0) return abc_aes128_gcm_seal(key, nonce, aad, data, output);
        if (strcmp(operation, "open") == 0) return abc_aes128_gcm_open(key, nonce, aad, data, output);
        break;
    default: break;
    }
    return ABC_EXT_INVALID;
}

static int compare(abc_ext_profile profile, const char *fields[FIELDS]) {
    abc_ext_bytes data[6] = {{NULL, 0}};
    abc_ext_bytes expected = {NULL, 0};
    unsigned char *out = NULL;
    int passed = 0;
    for (unsigned index = 0; index < 6; ++index) {
        if (!decode(fields[2 + index], &data[index])) {
            goto done;
        }
    }
    size_t iterations, length;
    if (!numeric(fields[8], &iterations) || !numeric(fields[9], &length)) {
        goto done;
    }
    int rejection = strcmp(fields[10], "!") == 0;
    if (rejection) {
        if (strcmp(fields[1], "open") != 0 || data[1].len < ABC_EXT_GCM_TAG_SIZE) {
            goto done;
        }
    } else if (!decode(fields[10], &expected)) {
        goto done;
    }
    size_t width = rejection ? data[1].len - ABC_EXT_GCM_TAG_SIZE : expected.len;
    if ((strcmp(fields[1], "hash") == 0 || strcmp(fields[1], "derive") == 0) && width != length) {
        goto done;
    }
    out = malloc(width + 1);
    if (out == NULL) {
        goto done;
    }
    memset(out, 0x5a, width + 1);
    abc_ext_status status = execute(profile, fields[1], data, iterations, (abc_ext_output){out, width});
    if (rejection) {
        passed = status == ABC_EXT_AUTH_FAILED;
        for (size_t i = 0; i < width; ++i) {
            passed = passed && out[i] == 0x5a;
        }
    } else {
        passed = status == ABC_EXT_OK && memcmp(out, expected.data, width) == 0;
    }
    passed = passed && out[width] == 0x5a;
    if (!passed) {
        fprintf(stderr, "native status %d, result width %zu\n", (int)status, width);
    }
done:
    free(out);
    free((void *)expected.data);
    for (unsigned index = 0; index < 6; ++index) {
        free((void *)data[index].data);
    }
    return passed;
}

static int boundaries(void) {
    unsigned char key[16] = {0}, nonce[12] = {0}, data[16] = {0};
    unsigned char sentry[255 * 48 + 1] = {0x5a};
    abc_ext_bytes empty = {NULL, 0};
    return abc_ext_digest(ABC_EXT_SHA224, empty, (abc_ext_output){sentry, 1}) == ABC_EXT_INVALID
        && abc_ext_derive(ABC_EXT_HKDF_SHA384, empty, empty, empty, 0,
                          (abc_ext_output){sentry, 255*48+1}) == ABC_EXT_INVALID
        && abc_ext_derive(ABC_EXT_PBKDF2_SHA512, empty, empty, empty, 0,
                          (abc_ext_output){sentry, 1}) == ABC_EXT_INVALID
        && abc_ext_open((abc_ext_bytes){key, 16}, (abc_ext_bytes){nonce, 12}, empty,
                        (abc_ext_bytes){data, 15}, (abc_ext_output){NULL, 0}) == ABC_EXT_INVALID
        && abc_ext_seal((abc_ext_bytes){key, 16}, (abc_ext_bytes){nonce, 11}, empty, empty,
                        (abc_ext_output){data, 16}) == ABC_EXT_INVALID
        && sentry[0] == 0x5a;
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "usage: vectors fixture [profile]\n");
        return 1;
    }
    FILE *fixture = fopen(argv[1], "r");
    char *line = malloc(MAX_RECORD);
    if (fixture == NULL || line == NULL) {
        fprintf(stderr, "unable to read fixture\n");
        if (fixture != NULL) {
            fclose(fixture);
        }
        free(line);
        return 1;
    }
    unsigned counts[ABC_EXT_PROFILE_COUNT] = {0};
    const char *names[ABC_EXT_PROFILE_COUNT] = {NULL};
    unsigned line_number = 0;
    int passed = 1;
    char saved_names[ABC_EXT_PROFILE_COUNT][64] = {{0}};
    while (fgets(line, MAX_RECORD, fixture) != NULL) {
        ++line_number;
        if (strlen(line) == MAX_RECORD - 1) {
            passed = 0;
            break;
        }
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        const char *fields[FIELDS];
        if (!split(line, fields)) {
            passed = 0;
            break;
        }
        if (argc == 3 && strcmp(fields[0], argv[2]) != 0) {
            continue;
        }
        abc_ext_profile profile = abc_ext_lookup(fields[0]);
        if (profile == ABC_EXT_PROFILE_COUNT || !compare(profile, fields)) {
            fprintf(stderr, "failed %s %s\n", fields[0], fields[1]);
            passed = 0;
            break;
        }
        if (counts[profile] == 0) {
            strcpy(saved_names[profile], fields[0]);
            names[profile] = saved_names[profile];
        }
        ++counts[profile];
    }
    if (ferror(fixture)) {
        passed = 0;
    }
    fclose(fixture);
    free(line);
    if (!passed) {
        fprintf(stderr, "failed at fixture line %u\n", line_number);
        return 1;
    }
    unsigned covered = 0;
    for (unsigned i = 0; i < ABC_EXT_PROFILE_COUNT; ++i) {
        if (counts[i] != 0) {
            ++covered;
            printf("%s: %u\n", names[i], counts[i]);
        }
    }
    if (covered != (argc == 3 ? 1u : ABC_EXT_PROFILE_COUNT) || !boundaries()) {
        fprintf(stderr, "incomplete fixture coverage or input boundaries failed\n");
        return 1;
    }
    printf("C %s; %u profiles passed\n", abc_ext_provider(), covered);
    return 0;
}
