#include "sponge.h"

#include <stdbool.h>
#include <string.h>

#include "../../../../crypto/hash/keccak-p1600/impl/c/abc_keccak_p1600_c.h"

typedef struct {
    uint64_t state[25];
    uint8_t block[168];
    size_t rate;
    size_t used;
    bool reduced;
} sponge;

static bool valid_input(abc_sponge_input input) {
    return input.len == 0 || input.data != NULL;
}

static bool valid_encoded_string(abc_sponge_input input) {
    return valid_input(input) && input.len <= UINT64_MAX / 8;
}

static bool valid_call(unsigned strength, uint8_t *output, size_t output_len) {
    return (strength == 128 || strength == 256) && (output_len == 0 || output != NULL);
}

static sponge sponge_init(unsigned strength, bool reduced) {
    return (sponge){.rate = 200 - strength / 4, .reduced = reduced};
}

static size_t min_size(size_t a, size_t b) {
    return a < b ? a : b;
}

static uint64_t load_le(const uint8_t *bytes) {
    return (uint64_t)bytes[0] | (uint64_t)bytes[1] << 8 | (uint64_t)bytes[2] << 16 |
           (uint64_t)bytes[3] << 24 | (uint64_t)bytes[4] << 32 | (uint64_t)bytes[5] << 40 |
           (uint64_t)bytes[6] << 48 | (uint64_t)bytes[7] << 56;
}

static void store_le(uint8_t *bytes, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) {
        bytes[i] = (uint8_t)(value >> (8 * i));
    }
}

static void permute(sponge *node) {
    if (node->reduced) {
        abc_keccak_p1600_c_permute12(node->state);
    } else {
        abc_keccak_p1600_c_permute(node->state);
    }
}

static void absorb(sponge *node, const uint8_t *block) {
    for (size_t i = 0; i < node->rate / 8; ++i) {
        node->state[i] ^= load_le(block + 8 * i);
    }
    permute(node);
}

static void write_bytes(sponge *node, const uint8_t *input, size_t length) {
    if (length == 0) {
        return;
    }
    if (node->used != 0) {
        const size_t take = min_size(length, node->rate - node->used);
        memcpy(node->block + node->used, input, take);
        node->used += take;
        if (node->used < node->rate) {
            return;
        }
        absorb(node, node->block);
        input += take;
        length -= take;
    }
    while (length >= node->rate) {
        absorb(node, input);
        input += node->rate;
        length -= node->rate;
    }
    memcpy(node->block, input, length);
    node->used = length;
}

static void write_input(sponge *node, abc_sponge_input input) {
    write_bytes(node, input.data, input.len);
}

static void finish(sponge *node, uint8_t domain, uint8_t *output, size_t output_len) {
    memset(node->block + node->used, 0, node->rate - node->used);
    node->block[node->used] = domain;
    node->block[node->rate - 1] |= 0x80;
    absorb(node, node->block);
    while (output_len != 0) {
        const size_t take = min_size(output_len, node->rate);
        for (size_t i = 0; i < (take + 7) / 8; ++i) {
            store_le(node->block + 8 * i, node->state[i]);
        }
        memcpy(output, node->block, take);
        output += take;
        output_len -= take;
        if (output_len != 0) {
            permute(node);
        }
    }
}

static size_t int_width(uint64_t value) {
    size_t width = 0;
    for (; value != 0; value >>= 8) {
        ++width;
    }
    return width;
}

static void left(sponge *node, uint64_t value) {
    uint8_t bytes[9];
    size_t width = value == 0 ? 1 : int_width(value);
    bytes[0] = (uint8_t)width;
    for (size_t i = 0; i < width; ++i) {
        bytes[width - i] = (uint8_t)(value >> (8 * i));
    }
    write_bytes(node, bytes, width + 1);
}

static size_t right_bytes(uint64_t value, bool kt, uint8_t bytes[9]) {
    size_t width = value == 0 && !kt ? 1 : int_width(value);
    for (size_t i = 0; i < width; ++i) {
        bytes[width - i - 1] = (uint8_t)(value >> (8 * i));
    }
    bytes[width] = (uint8_t)width;
    return width + 1;
}

static void right(sponge *node, uint64_t value, bool kt) {
    uint8_t bytes[9];
    size_t length = right_bytes(value, kt, bytes);
    write_bytes(node, bytes, length);
}

static void encode_string(sponge *node, abc_sponge_input value) {
    left(node, (uint64_t)value.len * 8);
    write_input(node, value);
}

static void align_rate(sponge *node) {
    static const uint8_t zeros[168] = {0};
    if (node->used != 0) {
        write_bytes(node, zeros, node->rate - node->used);
    }
}

static void customize(sponge *node, abc_sponge_input name, abc_sponge_input custom) {
    left(node, node->rate);
    encode_string(node, name);
    encode_string(node, custom);
    align_rate(node);
}

static void finish_sp185(sponge *node, int xof, uint8_t *output, size_t output_len) {
    right(node, xof ? 0 : (uint64_t)output_len * 8, false);
    finish(node, 0x04, output, output_len);
}

int abc_sponge_cshake(unsigned strength, abc_sponge_input message, abc_sponge_input name,
                     abc_sponge_input custom, uint8_t *output, size_t output_len) {
    if (!valid_call(strength, output, output_len) || !valid_input(message) ||
        !valid_encoded_string(name) || !valid_encoded_string(custom)) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    sponge node = sponge_init(strength, false);
    uint8_t domain = 0x1f;
    if (name.len != 0 || custom.len != 0) {
        customize(&node, name, custom);
        domain = 0x04;
    }
    write_input(&node, message);
    finish(&node, domain, output, output_len);
    return ABC_SPONGE_OK;
}

int abc_sponge_kmac(unsigned strength, int xof, abc_sponge_input key, abc_sponge_input message,
                   abc_sponge_input custom, uint8_t *output, size_t output_len) {
    static const uint8_t name[] = "KMAC";
    if (!valid_call(strength, output, output_len) || !valid_input(message) ||
        !valid_encoded_string(key) || !valid_encoded_string(custom) ||
        (!xof && output_len > UINT64_MAX / 8)) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    sponge node = sponge_init(strength, false);
    customize(&node, (abc_sponge_input){name, sizeof(name) - 1}, custom);
    left(&node, node.rate);
    encode_string(&node, key);
    align_rate(&node);
    write_input(&node, message);
    finish_sp185(&node, xof, output, output_len);
    return ABC_SPONGE_OK;
}

int abc_sponge_tuple_hash(unsigned strength, int xof, const abc_sponge_input *tuple,
                         size_t tuple_len, abc_sponge_input custom, uint8_t *output, size_t output_len) {
    static const uint8_t name[] = "TupleHash";
    if (!valid_call(strength, output, output_len) || (tuple_len != 0 && tuple == NULL) ||
        !valid_encoded_string(custom) || (!xof && output_len > UINT64_MAX / 8)) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    sponge node = sponge_init(strength, false);
    customize(&node, (abc_sponge_input){name, sizeof(name) - 1}, custom);
    for (size_t i = 0; i < tuple_len; ++i) {
        if (!valid_encoded_string(tuple[i])) {
            return ABC_SPONGE_INVALID_ARGUMENT;
        }
        encode_string(&node, tuple[i]);
    }
    finish_sp185(&node, xof, output, output_len);
    return ABC_SPONGE_OK;
}

int abc_sponge_parallel_hash(unsigned strength, int xof, abc_sponge_input message, size_t block_size,
                            abc_sponge_input custom, uint8_t *output, size_t output_len) {
    static const uint8_t name[] = "ParallelHash";
    if (!valid_call(strength, output, output_len) || !valid_input(message) || block_size == 0 ||
        !valid_encoded_string(custom) || (!xof && output_len > UINT64_MAX / 8)) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    sponge root = sponge_init(strength, false);
    customize(&root, (abc_sponge_input){name, sizeof(name) - 1}, custom);
    left(&root, block_size);
    uint8_t cv[64];
    uint64_t count = 0;
    while (message.len != 0) {
        const size_t take = min_size(message.len, block_size);
        sponge leaf = sponge_init(strength, false);
        write_bytes(&leaf, message.data, take);
        finish(&leaf, 0x1f, cv, strength / 4);
        write_bytes(&root, cv, strength / 4);
        message.data += take;
        message.len -= take;
        ++count;
    }
    right(&root, count, false);
    finish_sp185(&root, xof, output, output_len);
    return ABC_SPONGE_OK;
}

int abc_sponge_turbo_shake(unsigned strength, abc_sponge_input message, uint8_t domain,
                          uint8_t *output, size_t output_len) {
    if (!valid_call(strength, output, output_len) || !valid_input(message) || output_len == 0 ||
        domain == 0 || domain > 0x7f) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    sponge node = sponge_init(strength, true);
    write_input(&node, message);
    finish(&node, domain, output, output_len);
    return ABC_SPONGE_OK;
}

static void write_parts(sponge *node, abc_sponge_input parts[3]) {
    size_t limit = 8192;
    for (size_t i = 0; i < 3 && limit != 0; ++i) {
        const size_t take = min_size(parts[i].len, limit);
        if (take != 0) {
            write_bytes(node, parts[i].data, take);
            parts[i].data += take;
            parts[i].len -= take;
            limit -= take;
        }
    }
}

static bool remaining(const abc_sponge_input parts[3]) {
    return parts[0].len != 0 || parts[1].len != 0 || parts[2].len != 0;
}

int abc_sponge_kt(unsigned strength, abc_sponge_input message, abc_sponge_input custom,
                  uint8_t *output, size_t output_len) {
    static const uint8_t divider[8] = {3};
    static const uint8_t trailer[] = {0xff, 0xff};
    if (!valid_call(strength, output, output_len) || !valid_input(message) ||
        !valid_input(custom) || output_len == 0) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    uint8_t length[9];
    size_t encoded_len = right_bytes(custom.len, true, length);
    abc_sponge_input parts[3] = {message, custom, {length, encoded_len}};
    sponge root = sponge_init(strength, true);
    write_parts(&root, parts);
    if (!remaining(parts)) {
        finish(&root, 0x07, output, output_len);
        return ABC_SPONGE_OK;
    }
    write_bytes(&root, divider, sizeof(divider));
    uint8_t cv[64];
    uint64_t count = 0;
    while (remaining(parts)) {
        sponge leaf = sponge_init(strength, true);
        write_parts(&leaf, parts);
        finish(&leaf, 0x0b, cv, strength / 4);
        write_bytes(&root, cv, strength / 4);
        ++count;
    }
    right(&root, count, true);
    write_bytes(&root, trailer, sizeof(trailer));
    finish(&root, 0x06, output, output_len);
    return ABC_SPONGE_OK;
}

static uint64_t rotr(uint64_t word, unsigned distance) {
    return (word >> distance) | (word << (64 - distance));
}

static void ascon_permute(uint64_t state[5]) {
    uint64_t x0 = state[0], x1 = state[1], x2 = state[2], x3 = state[3], x4 = state[4];
    for (unsigned round = 0; round < 12; ++round) {
        x2 ^= 0xf0 - 0x0f * round;
        x0 ^= x4;
        x4 ^= x3;
        x2 ^= x1;
        uint64_t t0 = x0 ^ (~x1 & x2);
        uint64_t t1 = x1 ^ (~x2 & x3);
        uint64_t t2 = x2 ^ (~x3 & x4);
        uint64_t t3 = x3 ^ (~x4 & x0);
        const uint64_t t4 = x4 ^ (~x0 & x1);
        t1 ^= t0;
        t0 ^= t4;
        t3 ^= t2;
        t2 = ~t2;
        x0 = t0 ^ rotr(t0, 19) ^ rotr(t0, 28);
        x1 = t1 ^ rotr(t1, 61) ^ rotr(t1, 39);
        x2 = t2 ^ rotr(t2, 1) ^ rotr(t2, 6);
        x3 = t3 ^ rotr(t3, 10) ^ rotr(t3, 17);
        x4 = t4 ^ rotr(t4, 7) ^ rotr(t4, 41);
    }
    state[0] = x0;
    state[1] = x1;
    state[2] = x2;
    state[3] = x3;
    state[4] = x4;
}

static void ascon(const uint64_t initial[5], abc_sponge_input message,
                  uint8_t *output, size_t output_len) {
    uint64_t state[5];
    memcpy(state, initial, sizeof(state));
    while (message.len >= 8) {
        state[0] ^= load_le(message.data);
        ascon_permute(state);
        message.data += 8;
        message.len -= 8;
    }
    uint8_t tail[8] = {0};
    if (message.len != 0) {
        memcpy(tail, message.data, message.len);
    }
    tail[message.len] = 1;
    state[0] ^= load_le(tail);
    ascon_permute(state);
    while (output_len > 8) {
        store_le(output, state[0]);
        ascon_permute(state);
        output += 8;
        output_len -= 8;
    }
    store_le(tail, state[0]);
    memcpy(output, tail, output_len);
}

int abc_sponge_ascon_hash(abc_sponge_input message, uint8_t output[32]) {
    /* Post-initialization states from SP 800-232 Table 12. */
    static const uint64_t initial[5] = {
        UINT64_C(0x9b1e5494e934d681), UINT64_C(0x4bc3a01e333751d2), UINT64_C(0xae65396c6b34b81a),
        UINT64_C(0x3c7fd4a4d56a4db3), UINT64_C(0x1a5c464906c5976d),
    };
    if (!valid_input(message) || output == NULL) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    ascon(initial, message, output, 32);
    return ABC_SPONGE_OK;
}

int abc_sponge_ascon_xof(abc_sponge_input message, uint8_t *output, size_t output_len) {
    static const uint64_t initial[5] = {
        UINT64_C(0xda82ce768d9447eb), UINT64_C(0xcc7ce6c75f1ef969), UINT64_C(0xe7508fd780085631),
        UINT64_C(0x0ee0ea53416b58cc), UINT64_C(0xe0547524db6f0bde),
    };
    if (!valid_input(message) || output == NULL || output_len == 0) {
        return ABC_SPONGE_INVALID_ARGUMENT;
    }
    ascon(initial, message, output, output_len);
    return ABC_SPONGE_OK;
}
