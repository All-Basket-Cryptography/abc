#ifndef ABC_SIGNATURE_VERIFICATION_HPP
#define ABC_SIGNATURE_VERIFICATION_HPP

#include "../c/signature_verification.h"

#include <cstdint>
#include <span>

namespace abc::signature_verification {

using View = std::span<const std::uint8_t>;

inline bool verify(int profile, View public_key, View message, View signature) {
    return abc_signature_verification_verify(
        profile, {public_key.data(), public_key.size()},
        {message.data(), message.size()}, {signature.data(), signature.size()}) == 1;
}

}

#endif
