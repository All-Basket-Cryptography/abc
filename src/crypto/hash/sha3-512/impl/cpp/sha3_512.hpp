#ifndef ABC_SHA3_512_PROFILE_HPP
#define ABC_SHA3_512_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::sha3_512 {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input) {
    return extended::digest(extended::Profile::sha3_512, input, 64);
}

} // namespace abc::sha3_512

#endif
