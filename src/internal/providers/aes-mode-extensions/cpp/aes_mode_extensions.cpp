#include "aes_mode_extensions.hpp"

#include <stdexcept>

namespace abc::aes_mode_extensions {
namespace {

abc_aes_mode_extensions_input read(View view)
{
    return {view.data(), view.size()};
}

void check(abc_aes_mode_extensions_status status)
{
    if (status == ABC_AES_MODE_EXTENSIONS_INVALID) {
        throw std::invalid_argument("invalid AES mode parameters or lengths");
    }
    if (status != ABC_AES_MODE_EXTENSIONS_OK) {
        throw std::runtime_error("AES mode provider failed");
    }
}

using OutputOperation = decltype(&abc_aes_mode_extensions_seal);

Bytes apply(OutputOperation operation, int profile, View key, View iv, View input)
{
    std::size_t capacity;
    check(abc_aes_mode_extensions_capacity(profile, input.size(), &capacity));
    Bytes result(capacity);
    std::size_t written;
    check(operation(profile, read(key), read(iv), read(input), {result.data(), result.size()}, &written));
    result.resize(written);
    return result;
}

}

Bytes seal(int profile, View key, View iv, View input)
{
    return apply(abc_aes_mode_extensions_seal, profile, key, iv, input);
}

Bytes open(int profile, View key, View iv, View input)
{
    return apply(abc_aes_mode_extensions_open, profile, key, iv, input);
}

Bytes authenticate(int profile, View key, View nonce, View aad)
{
    return apply(abc_aes_mode_extensions_authenticate, profile, key, nonce, aad);
}

bool verify(int profile, View key, View nonce, View aad, View tag)
{
    const auto status = abc_aes_mode_extensions_verify(profile, read(key), read(nonce), read(aad), read(tag));
    if (status == ABC_AES_MODE_EXTENSIONS_AUTH_FAILED) {
        return false;
    }
    check(status);
    return true;
}
}
