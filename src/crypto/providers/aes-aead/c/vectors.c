#include "vector_fixture.h"

static int matches(const abc_aes_aead_vector *vector) {
    if (vector->encrypt && vector->input.len > SIZE_MAX - ABC_AES_AEAD_TAG_SIZE) {
        return 0;
    }
    size_t length = vector->encrypt ? vector->input.len + ABC_AES_AEAD_TAG_SIZE
                    : vector->input.len < ABC_AES_AEAD_TAG_SIZE ? 0
                    : vector->input.len - ABC_AES_AEAD_TAG_SIZE;
    unsigned char *out = (unsigned char *)malloc(length == 0 ? 1 : length);
    if (out == NULL) {
        return 0;
    }
    memset(out, 0xa5, length);
    abc_aes_aead_output target = {out, length};
    abc_aes_aead_status status = vector->encrypt
        ? abc_aes_aead_seal(vector->profile, vector->key, vector->nonce, vector->aad, vector->input, target)
        : abc_aes_aead_open(vector->profile, vector->key, vector->nonce, vector->aad, vector->input, target);
    int pass;
    if (vector->reject) {
        pass = status == ABC_AES_AEAD_AUTH_FAILED;
        for (size_t i = 0; i < length; ++i) {
            pass = pass && out[i] == 0xa5;
        }
    } else {
        pass = status == ABC_AES_AEAD_OK && vector->expected.len == length
               && memcmp(out, vector->expected.data, length) == 0;
    }
    free(out);
    return pass;
}

int main(int argc, char **argv) {
    return argc == 2 && replay_fixture(argv[1], matches) ? 0 : 1;
}
