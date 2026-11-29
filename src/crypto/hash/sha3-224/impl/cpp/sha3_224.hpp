#ifndef ABC_SHA3_224_PROFILE_HPP
#define ABC_SHA3_224_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::sha3_224 {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input) {
    return extended::digest(extended::Profile::sha3_224, input, 28);
}

} // namespace abc::sha3_224

#endif
