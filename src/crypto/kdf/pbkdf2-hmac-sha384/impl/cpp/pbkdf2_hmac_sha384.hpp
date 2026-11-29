#ifndef ABC_PBKDF2_SHA384_PROFILE_HPP
#define ABC_PBKDF2_SHA384_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::pbkdf2_hmac_sha384 {

using extended::Bytes;
using extended::View;

inline Bytes derive(View password, View salt, std::size_t iterations, std::size_t length) {
    return extended::derive(extended::Profile::pbkdf2_hmac_sha384, password, salt, {}, iterations, length);
}

} // namespace abc::pbkdf2_hmac_sha384

#endif
