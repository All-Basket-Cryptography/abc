#include "vector_fixture.h"
#include "../../../../crypto/cipher/xchacha20/impl/c/xchacha20.h"
#include "../../../../crypto/aead/xchacha20-poly1305/impl/c/xchacha20_poly1305.h"

static int matches(const xchacha_vector *vector) {
    size_t length = vector->input.len;
    if (vector->operation == FIXTURE_SEAL) {
        if (length > SIZE_MAX - ABC_XCHACHA_TAG_SIZE) {
            return 0;
        }
        length += ABC_XCHACHA_TAG_SIZE;
    } else if (vector->operation == FIXTURE_OPEN) {
        length = length < ABC_XCHACHA_TAG_SIZE ? 0 : length - ABC_XCHACHA_TAG_SIZE;
    }
    unsigned char *out = (unsigned char *)malloc(length == 0 ? 1 : length);
    if (out == NULL) {
        return 0;
    }
    memset(out, 0xa5, length);
    abc_xchacha_output target = {out, length};
    abc_xchacha_status status;
    switch (vector->operation) {
    case FIXTURE_XOR:
        status = abc_xchacha20_xor(vector->key, vector->nonce, vector->counter, vector->input, target);
        break;
    case FIXTURE_SEAL:
        status = abc_xchacha20_poly1305_seal(vector->key, vector->nonce, vector->aad, vector->input, target);
        break;
    default:
        status = abc_xchacha20_poly1305_open(vector->key, vector->nonce, vector->aad, vector->input, target);
        break;
    }
    int pass;
    if (vector->reject) {
        pass = status == expected_rejection(vector);
        for (size_t i = 0; pass && i < length; ++i) {
            pass = out[i] == 0xa5;
        }
    } else {
        pass = status == ABC_XCHACHA_OK && vector->expected.len == length
            && memcmp(out, vector->expected.data, length) == 0;
    }
    free(out);
    return pass;
}

static int overlapping_buffers(void) {
    unsigned char raw_key[ABC_XCHACHA_KEY_SIZE] = {0};
    unsigned char aead_key[ABC_XCHACHA_KEY_SIZE] = {1};
    unsigned char nonce[ABC_XCHACHA_NONCE_SIZE] = {2};
    const unsigned char message[] = {3, 4, 5, 6, 7};
    const abc_xchacha_input raw = {raw_key, sizeof(raw_key)}, aead = {aead_key, sizeof(aead_key)};
    const abc_xchacha_input iv = {nonce, sizeof(nonce)}, empty = {NULL, 0};
    const abc_xchacha_input plaintext = {message, sizeof(message)};
    unsigned char bytes[sizeof(message) + ABC_XCHACHA_TAG_SIZE + 1];
    unsigned char reference[sizeof(message)];
    memcpy(bytes, message, sizeof(message));
    if (abc_xchacha20_xor(raw, iv, 0, plaintext, (abc_xchacha_output){reference, sizeof(reference)}) != ABC_XCHACHA_OK
            || abc_xchacha20_xor(raw, iv, 0, (abc_xchacha_input){bytes, sizeof(message)},
               (abc_xchacha_output){bytes + 1, sizeof(message)}) != ABC_XCHACHA_OK
            || memcmp(bytes + 1, reference, sizeof(reference)) != 0) {
        return 0;
    }
    memcpy(bytes, message, sizeof(message));
    const size_t packet_size = sizeof(message) + ABC_XCHACHA_TAG_SIZE;
    if (abc_xchacha20_poly1305_seal(aead, iv, empty, (abc_xchacha_input){bytes, sizeof(message)},
               (abc_xchacha_output){bytes, packet_size}) != ABC_XCHACHA_OK
            || abc_xchacha20_poly1305_open(aead, iv, empty, (abc_xchacha_input){bytes, packet_size},
               (abc_xchacha_output){bytes + 1, sizeof(message)}) != ABC_XCHACHA_OK) {
        return 0;
    }
    return memcmp(bytes + 1, message, sizeof(message)) == 0;
}

int main(int argc, char **argv) {
    if (!overlapping_buffers()) {
        fputs("overlapping buffers mismatch\n", stderr);
        return 1;
    }
    return argc == 2 && replay_fixture(argv[1], matches) ? 0 : 1;
}
