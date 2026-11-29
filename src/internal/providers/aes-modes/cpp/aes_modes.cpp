#include "aes_modes.hpp"

#include <stdexcept>
#include <utility>

namespace abc::aes_modes {
namespace {

abc_aes_modes_input view(View value) {
    return {value.data(), value.size()};
}

void check(abc_aes_modes_status status) {
    if (status == ABC_AES_MODES_INVALID) {
        throw std::invalid_argument("invalid AES mode parameters or lengths");
    }
    if (status != ABC_AES_MODES_OK) {
        throw std::runtime_error("AES mode provider failed");
    }
}

std::optional<Bytes> apply(int profile, bool opening, View key, View context, View input) {
    std::size_t capacity;
    const auto sizing = abc_aes_modes_capacity(profile, opening, input.size(), &capacity);
    if (sizing == ABC_AES_MODES_AUTH_FAILED) return std::nullopt;
    check(sizing);

    Bytes result(capacity);
    std::size_t written;
    const auto action = opening ? abc_aes_modes_open : abc_aes_modes_seal;
    const auto status = action(profile, view(key), view(context), view(input),
                               {result.data(), result.size()}, &written);
    if (status == ABC_AES_MODES_AUTH_FAILED) return std::nullopt;
    check(status);
    result.resize(written);
    return result;
}

} // namespace

Bytes seal(int profile, View key, View context, View input) {
    auto result = apply(profile, false, key, context, input);
    if (!result) throw std::runtime_error("AES mode provider failed");
    return std::move(*result);
}

std::optional<Bytes> open(int profile, View key, View context, View input) {
    return apply(profile, true, key, context, input);
}

} // namespace abc::aes_modes
