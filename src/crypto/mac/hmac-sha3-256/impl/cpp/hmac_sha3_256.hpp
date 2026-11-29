#ifndef ABC_HMAC_SHA3_256_PROFILE_HPP
#define ABC_HMAC_SHA3_256_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::hmac_sha3_256 {

using extended::Bytes;
using extended::View;

inline Bytes authenticate(View key, View input) {
    return extended::authenticate(extended::Profile::hmac_sha3_256, key, input);
}

} // namespace abc::hmac_sha3_256

#endif
