#ifndef ABC_HMAC_SHA384_PROFILE_HPP
#define ABC_HMAC_SHA384_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::hmac_sha384 {

using extended::Bytes;
using extended::View;

inline Bytes authenticate(View key, View input) {
    return extended::authenticate(extended::Profile::hmac_sha384, key, input);
}

} // namespace abc::hmac_sha384

#endif
