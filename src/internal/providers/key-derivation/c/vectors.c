#include <stddef.h>
#include <stdint.h>

#include "crypto/kdf/kbkdf-ctr-hmac-sha256/impl/c/kbkdf_ctr_hmac_sha256.h"
#include "crypto/kdf/kbkdf-ctr-hmac-sha384/impl/c/kbkdf_ctr_hmac_sha384.h"
#include "crypto/kdf/kbkdf-ctr-hmac-sha512/impl/c/kbkdf_ctr_hmac_sha512.h"
#include "crypto/kdf/kbkdf-ctr-hmac-sha3-256/impl/c/kbkdf_ctr_hmac_sha3_256.h"
#include "crypto/kdf/onestep-sha256/impl/c/onestep_sha256.h"
#include "crypto/kdf/onestep-sha384/impl/c/onestep_sha384.h"
#include "crypto/kdf/onestep-sha512/impl/c/onestep_sha512.h"
#include "crypto/kdf/onestep-sha3-256/impl/c/onestep_sha3_256.h"
#include "crypto/kdf/onestep-hmac-sha256/impl/c/onestep_hmac_sha256.h"
#include "crypto/kdf/onestep-hmac-sha384/impl/c/onestep_hmac_sha384.h"
#include "crypto/kdf/onestep-hmac-sha512/impl/c/onestep_hmac_sha512.h"
#include "crypto/kdf/onestep-hmac-sha3-256/impl/c/onestep_hmac_sha3_256.h"
#include "crypto/kdf/x963kdf-sha256/impl/c/x963kdf_sha256.h"
#include "crypto/kdf/x963kdf-sha384/impl/c/x963kdf_sha384.h"
#include "crypto/kdf/x963kdf-sha512/impl/c/x963kdf_sha512.h"
#include "crypto/kdf/x963kdf-sha3-256/impl/c/x963kdf_sha3_256.h"
#include "crypto/kdf/tls13-expand-label-sha256/impl/c/tls13_expand_label_sha256.h"
#include "crypto/kdf/tls13-expand-label-sha384/impl/c/tls13_expand_label_sha384.h"
#include "crypto/kdf/kbkdf-kmac128/impl/c/kbkdf_kmac128.h"
#include "crypto/kdf/kbkdf-kmac256/impl/c/kbkdf_kmac256.h"

#ifdef _WIN32
#define ABC_VECTOR_API __declspec(dllexport)
#else
#define ABC_VECTOR_API __attribute__((visibility("default")))
#endif

typedef struct {
    abc_kdf_input secret, info, salt, label;
} inputs;

typedef int (*operation)(const inputs *, uint8_t *, size_t);

static int run_kbkdf_ctr_hmac_sha256(const inputs *v, uint8_t *output, size_t length) {
    return abc_kbkdf_ctr_hmac_sha256_derive(v->secret, v->info, output, length);
}

static int run_kbkdf_ctr_hmac_sha384(const inputs *v, uint8_t *output, size_t length) {
    return abc_kbkdf_ctr_hmac_sha384_derive(v->secret, v->info, output, length);
}

static int run_kbkdf_ctr_hmac_sha512(const inputs *v, uint8_t *output, size_t length) {
    return abc_kbkdf_ctr_hmac_sha512_derive(v->secret, v->info, output, length);
}

static int run_kbkdf_ctr_hmac_sha3_256(const inputs *v, uint8_t *output, size_t length) {
    return abc_kbkdf_ctr_hmac_sha3_256_derive(v->secret, v->info, output, length);
}

static int run_onestep_sha256(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_sha256_derive(v->secret, v->info, output, length);
}

static int run_onestep_sha384(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_sha384_derive(v->secret, v->info, output, length);
}

static int run_onestep_sha512(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_sha512_derive(v->secret, v->info, output, length);
}

static int run_onestep_sha3_256(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_sha3_256_derive(v->secret, v->info, output, length);
}

static int run_onestep_hmac_sha256(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_hmac_sha256_derive(v->secret, v->info, v->salt, output, length);
}

static int run_onestep_hmac_sha384(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_hmac_sha384_derive(v->secret, v->info, v->salt, output, length);
}

static int run_onestep_hmac_sha512(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_hmac_sha512_derive(v->secret, v->info, v->salt, output, length);
}

static int run_onestep_hmac_sha3_256(const inputs *v, uint8_t *output, size_t length) {
    return abc_onestep_hmac_sha3_256_derive(v->secret, v->info, v->salt, output, length);
}

static int run_x963kdf_sha256(const inputs *v, uint8_t *output, size_t length) {
    return abc_x963kdf_sha256_derive(v->secret, v->info, output, length);
}

static int run_x963kdf_sha384(const inputs *v, uint8_t *output, size_t length) {
    return abc_x963kdf_sha384_derive(v->secret, v->info, output, length);
}

static int run_x963kdf_sha512(const inputs *v, uint8_t *output, size_t length) {
    return abc_x963kdf_sha512_derive(v->secret, v->info, output, length);
}

static int run_x963kdf_sha3_256(const inputs *v, uint8_t *output, size_t length) {
    return abc_x963kdf_sha3_256_derive(v->secret, v->info, output, length);
}

static int run_tls13_expand_label_sha256(const inputs *v, uint8_t *output, size_t length) {
    return abc_tls13_expand_label_sha256_derive(v->secret, v->label, v->info, output, length);
}

static int run_tls13_expand_label_sha384(const inputs *v, uint8_t *output, size_t length) {
    return abc_tls13_expand_label_sha384_derive(v->secret, v->label, v->info, output, length);
}

static int run_kbkdf_kmac128(const inputs *v, uint8_t *output, size_t length) {
    return abc_kbkdf_kmac128_derive(v->secret, v->label, v->info, output, length);
}

static int run_kbkdf_kmac256(const inputs *v, uint8_t *output, size_t length) {
    return abc_kbkdf_kmac256_derive(v->secret, v->label, v->info, output, length);
}

static const operation operations[] = {
    run_kbkdf_ctr_hmac_sha256,
    run_kbkdf_ctr_hmac_sha384,
    run_kbkdf_ctr_hmac_sha512,
    run_kbkdf_ctr_hmac_sha3_256,
    run_onestep_sha256,
    run_onestep_sha384,
    run_onestep_sha512,
    run_onestep_sha3_256,
    run_onestep_hmac_sha256,
    run_onestep_hmac_sha384,
    run_onestep_hmac_sha512,
    run_onestep_hmac_sha3_256,
    run_x963kdf_sha256,
    run_x963kdf_sha384,
    run_x963kdf_sha512,
    run_x963kdf_sha3_256,
    run_tls13_expand_label_sha256,
    run_tls13_expand_label_sha384,
    run_kbkdf_kmac128,
    run_kbkdf_kmac256,
};
static volatile uint8_t measured_output;

ABC_VECTOR_API int abc_key_derivation_vectors(size_t profile, const inputs *v, uint8_t *output,
                                              size_t length, size_t repetitions) {
    if (profile >= sizeof(operations) / sizeof(operations[0])) {
        return ABC_KDF_INVALID_ARGUMENT;
    }
    const operation derive = operations[profile];
    for (size_t i = 0; i < repetitions; ++i) {
        const int status = derive(v, output, length);
        if (status != ABC_KDF_OK) {
            return status;
        }
    }
    if (length != 0) {
        measured_output = output[0];
    }
    return ABC_KDF_OK;
}
