#include "aes_aead.hpp"
#include "../../../../crypto/aead/aes192-gcm/impl/cpp/aes192_gcm.hpp"
#include "../../../../crypto/aead/aes128-ccm/impl/cpp/aes128_ccm.hpp"
#include "../../../../crypto/aead/aes192-ccm/impl/cpp/aes192_ccm.hpp"
#include "../../../../crypto/aead/aes256-ccm/impl/cpp/aes256_ccm.hpp"
#include "../c/vector_fixture.h"
#include <algorithm>
#include <exception>

namespace {
abc::aes_aead::View span(abc_aes_aead_input input) {
    return {input.data, input.len};
}

int matches(const abc_aes_aead_vector *vector) {
    using namespace abc::aes_aead;
    const auto key = span(vector->key), nonce = span(vector->nonce), aad = span(vector->aad), data = span(vector->input);
    std::optional<Bytes> result;
    switch (vector->profile) {
    case ABC_AES192_GCM:
        result = vector->encrypt ? std::optional<Bytes>(abc::aes192_gcm::seal(key, nonce, aad, data))
                                 : abc::aes192_gcm::open(key, nonce, aad, data);
        break;
    case ABC_AES128_CCM:
        result = vector->encrypt ? std::optional<Bytes>(abc::aes128_ccm::seal(key, nonce, aad, data))
                                 : abc::aes128_ccm::open(key, nonce, aad, data);
        break;
    case ABC_AES192_CCM:
        result = vector->encrypt ? std::optional<Bytes>(abc::aes192_ccm::seal(key, nonce, aad, data))
                                 : abc::aes192_ccm::open(key, nonce, aad, data);
        break;
    case ABC_AES256_CCM:
        result = vector->encrypt ? std::optional<Bytes>(abc::aes256_ccm::seal(key, nonce, aad, data))
                                 : abc::aes256_ccm::open(key, nonce, aad, data);
        break;
    default: return 0;
    }
    if (vector->reject) {
        return !result;
    }
    const auto expected = span(vector->expected);
    return result && std::ranges::equal(*result, expected);
}
}

int main(int argc, char **argv) {
    try {
        return argc == 2 && replay_fixture(argv[1], matches) ? 0 : 1;
    } catch (const std::exception &error) {
        fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
