#ifndef ABC_SHA512_256_PROFILE_HPP
#define ABC_SHA512_256_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::sha512_256 {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input) {
    return extended::digest(extended::Profile::sha512_256, input, 32);
}

} // namespace abc::sha512_256

#endif
