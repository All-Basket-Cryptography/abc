#ifndef ABC_SHA384_PROFILE_HPP
#define ABC_SHA384_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::sha384 {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input) {
    return extended::digest(extended::Profile::sha384, input, 48);
}

} // namespace abc::sha384

#endif
