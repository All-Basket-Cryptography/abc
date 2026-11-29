#ifndef ABC_SHA224_PROFILE_HPP
#define ABC_SHA224_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::sha224 {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input) {
    return extended::digest(extended::Profile::sha224, input, 28);
}

} // namespace abc::sha224

#endif
