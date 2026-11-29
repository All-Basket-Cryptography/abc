#include "aes_aead.hpp"
#include "../c/vector_fixture.h"
#include <algorithm>
#include <exception>

namespace {
abc::aes_aead::View span(abc_aes_aead_input input) {
    return {input.data, input.len};
}

int matches(const abc_aes_aead_vector *vector) {
    using namespace abc::aes_aead;
    const auto profile = static_cast<Profile>(vector->profile);
    const auto key = span(vector->key), nonce = span(vector->nonce), aad = span(vector->aad), data = span(vector->input);
    auto result = vector->encrypt ? std::optional<Bytes>(seal(profile, key, nonce, aad, data))
                                  : open(profile, key, nonce, aad, data);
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
