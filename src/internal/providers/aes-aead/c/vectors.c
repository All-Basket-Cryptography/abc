#include "vector_fixture.h"
#include "../../../../crypto/aead/aes192-gcm/impl/c/aes192_gcm.h"
#include "../../../../crypto/aead/aes128-ccm/impl/c/aes128_ccm.h"
#include "../../../../crypto/aead/aes192-ccm/impl/c/aes192_ccm.h"
#include "../../../../crypto/aead/aes256-ccm/impl/c/aes256_ccm.h"

static abc_aes_aead_status evaluate(const abc_aes_aead_vector *vector, abc_aes_aead_output output) {
    const abc_aes_aead_input key = vector->key, nonce = vector->nonce, aad = vector->aad, input = vector->input;
    switch (vector->profile) {
    case ABC_AES192_GCM:
        return vector->encrypt ? abc_aes192_gcm_seal(key, nonce, aad, input, output)
                               : abc_aes192_gcm_open(key, nonce, aad, input, output);
    case ABC_AES128_CCM:
        return vector->encrypt ? abc_aes128_ccm_seal(key, nonce, aad, input, output)
                               : abc_aes128_ccm_open(key, nonce, aad, input, output);
    case ABC_AES192_CCM:
        return vector->encrypt ? abc_aes192_ccm_seal(key, nonce, aad, input, output)
                               : abc_aes192_ccm_open(key, nonce, aad, input, output);
    case ABC_AES256_CCM:
        return vector->encrypt ? abc_aes256_ccm_seal(key, nonce, aad, input, output)
                               : abc_aes256_ccm_open(key, nonce, aad, input, output);
    default: return ABC_AES_AEAD_INVALID;
    }
}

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
    abc_aes_aead_status status = evaluate(vector, target);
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
