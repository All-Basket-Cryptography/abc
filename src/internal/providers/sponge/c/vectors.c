#include <stddef.h>
#include <stdint.h>

#include "crypto/hash/cshake128/impl/c/cshake128.h"
#include "crypto/hash/cshake256/impl/c/cshake256.h"
#include "crypto/mac/kmac128/impl/c/kmac128.h"
#include "crypto/mac/kmacxof128/impl/c/kmacxof128.h"
#include "crypto/mac/kmac256/impl/c/kmac256.h"
#include "crypto/mac/kmacxof256/impl/c/kmacxof256.h"
#include "crypto/hash/tuplehash128/impl/c/tuplehash128.h"
#include "crypto/hash/tuplehashxof128/impl/c/tuplehashxof128.h"
#include "crypto/hash/tuplehash256/impl/c/tuplehash256.h"
#include "crypto/hash/tuplehashxof256/impl/c/tuplehashxof256.h"
#include "crypto/hash/parallelhash128/impl/c/parallelhash128.h"
#include "crypto/hash/parallelhashxof128/impl/c/parallelhashxof128.h"
#include "crypto/hash/parallelhash256/impl/c/parallelhash256.h"
#include "crypto/hash/parallelhashxof256/impl/c/parallelhashxof256.h"
#include "crypto/hash/turboshake128/impl/c/turboshake128.h"
#include "crypto/hash/turboshake256/impl/c/turboshake256.h"
#include "crypto/hash/kt128/impl/c/kt128.h"
#include "crypto/hash/kt256/impl/c/kt256.h"
#include "crypto/hash/ascon-hash256/impl/c/ascon_hash256.h"
#include "crypto/hash/ascon-xof128/impl/c/ascon_xof128.h"

#ifdef _WIN32
#define ABC_VECTOR_API __declspec(dllexport)
#else
#define ABC_VECTOR_API __attribute__((visibility("default")))
#endif

typedef struct {
    abc_sponge_input message, name, custom, key;
    const abc_sponge_input *tuple;
    size_t tuple_len;
    size_t block_size;
    uint8_t domain;
} inputs;

typedef int (*operation)(const inputs *, uint8_t *, size_t);

static int run_cshake128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_cshake128_digest(v->message, v->name, v->custom, output, output_len);
}

static int run_cshake256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_cshake256_digest(v->message, v->name, v->custom, output, output_len);
}

static int run_kmac128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_kmac128_authenticate(v->key, v->message, v->custom, output, output_len);
}

static int run_kmacxof128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_kmacxof128_authenticate(v->key, v->message, v->custom, output, output_len);
}

static int run_kmac256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_kmac256_authenticate(v->key, v->message, v->custom, output, output_len);
}

static int run_kmacxof256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_kmacxof256_authenticate(v->key, v->message, v->custom, output, output_len);
}

static int run_tuplehash128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_tuplehash128_digest(v->tuple, v->tuple_len, v->custom, output, output_len);
}

static int run_tuplehashxof128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_tuplehashxof128_digest(v->tuple, v->tuple_len, v->custom, output, output_len);
}

static int run_tuplehash256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_tuplehash256_digest(v->tuple, v->tuple_len, v->custom, output, output_len);
}

static int run_tuplehashxof256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_tuplehashxof256_digest(v->tuple, v->tuple_len, v->custom, output, output_len);
}

static int run_parallelhash128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_parallelhash128_digest(v->message, v->block_size, v->custom, output, output_len);
}

static int run_parallelhashxof128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_parallelhashxof128_digest(v->message, v->block_size, v->custom, output, output_len);
}

static int run_parallelhash256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_parallelhash256_digest(v->message, v->block_size, v->custom, output, output_len);
}

static int run_parallelhashxof256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_parallelhashxof256_digest(v->message, v->block_size, v->custom, output, output_len);
}

static int run_turboshake128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_turboshake128_digest(v->message, v->domain, output, output_len);
}

static int run_turboshake256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_turboshake256_digest(v->message, v->domain, output, output_len);
}

static int run_kt128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_kt128_digest(v->message, v->custom, output, output_len);
}

static int run_kt256(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_kt256_digest(v->message, v->custom, output, output_len);
}

static int run_ascon_hash256(const inputs *v, uint8_t *output, size_t output_len) {
    return output_len == 32 ? abc_ascon_hash256_digest(v->message, output) : ABC_SPONGE_INVALID_ARGUMENT;
}

static int run_ascon_xof128(const inputs *v, uint8_t *output, size_t output_len) {
    return abc_ascon_xof128_digest(v->message, output, output_len);
}

static const operation operations[] = {
    run_cshake128,
    run_cshake256,
    run_kmac128,
    run_kmacxof128,
    run_kmac256,
    run_kmacxof256,
    run_tuplehash128,
    run_tuplehashxof128,
    run_tuplehash256,
    run_tuplehashxof256,
    run_parallelhash128,
    run_parallelhashxof128,
    run_parallelhash256,
    run_parallelhashxof256,
    run_turboshake128,
    run_turboshake256,
    run_kt128,
    run_kt256,
    run_ascon_hash256,
    run_ascon_xof128,
};

static volatile uint8_t measured_output;

ABC_VECTOR_API int abc_sponge_vectors(size_t profile, const inputs *v, uint8_t *output,
                                     size_t output_len, size_t repetitions) {
    if (profile >= sizeof(operations) / sizeof(operations[0])) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    const operation run = operations[profile];
    for (size_t i = 0; i < repetitions; ++i) {
        const int status = run(v, output, output_len);
        if (status != ABC_SPONGE_OK) {
            return status;
        }
    }
    if (output_len != 0) {
        measured_output = output[0];
    }
    return ABC_SPONGE_OK;
}
