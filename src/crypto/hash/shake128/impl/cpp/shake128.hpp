#ifndef ABC_SHAKE128_PROFILE_HPP
#define ABC_SHAKE128_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::shake128 {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input, std::size_t length) {
    return extended::digest(extended::Profile::shake128, input, length);
}

} // namespace abc::shake128

#endif
