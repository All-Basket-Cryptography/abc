#ifndef ABC_AES128_PROFILE_HPP
#define ABC_AES128_PROFILE_HPP

#include "../../../../../internal/providers/extended/cpp/extended.hpp"

namespace abc::aes128 {

using extended::Bytes;
using extended::View;

using extended::Block;

inline Block encrypt(View key, View input) {
    return extended::encrypt(extended::Profile::aes128, key, input);
}

inline Block decrypt(View key, View input) {
    return extended::decrypt(extended::Profile::aes128, key, input);
}

} // namespace abc::aes128

#endif
