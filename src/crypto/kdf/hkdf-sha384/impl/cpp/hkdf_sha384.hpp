#ifndef ABC_HKDF_SHA384_PROFILE_HPP
#define ABC_HKDF_SHA384_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::hkdf_sha384 {

using extended::Bytes;
using extended::View;

inline Bytes derive(View ikm, View salt, View info, std::size_t length) {
    return extended::derive(extended::Profile::hkdf_sha384, ikm, salt, info, 0, length);
}

} // namespace abc::hkdf_sha384

#endif
