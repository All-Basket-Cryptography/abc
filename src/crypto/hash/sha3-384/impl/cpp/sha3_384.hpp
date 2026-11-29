#ifndef ABC_SHA3_384_PROFILE_HPP
#define ABC_SHA3_384_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::sha3_384 {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input) {
    return extended::digest(extended::Profile::sha3_384, input, 48);
}

} // namespace abc::sha3_384

#endif
