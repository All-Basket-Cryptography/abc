#ifndef ABC_AES192_PROFILE_HPP
#define ABC_AES192_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::aes192 {

using extended::Bytes;
using extended::View;

using extended::Block;

inline Block encrypt(View key, View input) {
    return extended::encrypt(extended::Profile::aes192, key, input);
}

inline Block decrypt(View key, View input) {
    return extended::decrypt(extended::Profile::aes192, key, input);
}

} // namespace abc::aes192

#endif
