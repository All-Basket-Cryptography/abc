#ifndef ABC_BLAKE2S_PROFILE_HPP
#define ABC_BLAKE2S_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::blake2s {

using extended::Bytes;
using extended::View;

inline Bytes digest(View input) {
    return extended::digest(extended::Profile::blake2s, input, 32);
}

} // namespace abc::blake2s

#endif
