#include "interop.hpp"

#include <stdexcept>

namespace abc::interop {

Bytes run(int profile, View key, View input, View context, std::uint64_t factor, std::size_t size) {
    const abc_interop_input key_view{key.data(), key.size()};
    const abc_interop_input input_view{input.data(), input.size()};
    const abc_interop_input context_view{context.data(), context.size()};
    const auto capacity = abc_interop_capacity(profile, key_view, input_view, context_view, factor, size);
    if (capacity == SIZE_MAX) throw std::invalid_argument("ABC interop parameters are invalid");
    Bytes output(capacity);
    const auto status = abc_interop_run(profile, key_view, input_view, context_view,
        factor, size, {output.data(), output.size()});
    if (status != ABC_INTEROP_OK) throw std::runtime_error("ABC interop provider failed");
    return output;
}

}
