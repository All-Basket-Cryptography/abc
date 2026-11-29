#include "xchacha.hpp"
#include "../../../../crypto/cipher/xchacha20/impl/cpp/xchacha20.hpp"
#include "../../../../crypto/aead/xchacha20-poly1305/impl/cpp/xchacha20_poly1305.hpp"
#include "../c/vector_fixture.h"

#include <algorithm>
#include <stdexcept>

namespace {
abc::xchacha::View span(abc_xchacha_input input) {
    return {input.data, input.len};
}

int matches(const xchacha_vector *vector) {
    using namespace abc::xchacha;
    const auto key = span(vector->key), nonce = span(vector->nonce);
    const auto aad = span(vector->aad), input = span(vector->input);
    std::optional<Bytes> result;
    try {
        switch (vector->operation) {
        case FIXTURE_XOR:
            result = abc::xchacha20::xor_stream(key, nonce, vector->counter, input);
            break;
        case FIXTURE_SEAL:
            result = abc::xchacha20_poly1305::seal(key, nonce, aad, input);
            break;
        case FIXTURE_OPEN:
            result = abc::xchacha20_poly1305::open(key, nonce, aad, input);
            break;
        }
    } catch (const std::invalid_argument &) {
        return vector->reject && expected_rejection(vector) == ABC_XCHACHA_INVALID;
    }
    if (vector->reject) {
        return !result && expected_rejection(vector) == ABC_XCHACHA_AUTH_FAILED;
    }
    return result && std::ranges::equal(*result, span(vector->expected));
}
} // namespace

int main(int argc, char **argv) {
    try {
        return argc == 2 && replay_fixture(argv[1], matches) ? 0 : 1;
    } catch (const std::exception &error) {
        fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
