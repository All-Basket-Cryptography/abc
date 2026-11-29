#include "sponge.hpp"
#include "../../../../crypto/hash/keccak-p1600/impl/cpp/keccak_p1600.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace abc::sponge {
namespace {

namespace keccak = abc::native_keccak_p1600;

constexpr std::size_t rate(Strength strength) {
    return strength == Strength::bits128 ? 168 : 136;
}

constexpr std::size_t chaining_bytes(Strength strength) {
    return strength == Strength::bits128 ? 32 : 64;
}

std::uint64_t bit_count(std::size_t bytes) {
    if (bytes > std::numeric_limits<std::uint64_t>::max() / 8) {
        throw std::length_error("bit length exceeds the byte-oriented interface");
    }
    return static_cast<std::uint64_t>(bytes) * 8;
}

View text(std::string_view value) {
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}

struct IntegerEncoding {
    std::array<std::uint8_t, 9> buffer{};
    std::size_t length = 0;
    View bytes() const { return View(buffer).first(length); }
};

IntegerEncoding encode(std::uint64_t value, bool left, bool kangaroo = false) {
    IntegerEncoding result;
    const auto bits = static_cast<unsigned>(std::bit_width(value));
    const auto width = static_cast<std::size_t>(std::max(kangaroo ? 0U : 1U, (bits + 7U) / 8U));
    for (std::size_t i = 0; i < width; ++i) {
        result.buffer[i + static_cast<std::size_t>(left)] =
            static_cast<std::uint8_t>(value >> (8 * (width - 1 - i)));
    }
    result.buffer[left ? 0 : width] = static_cast<std::uint8_t>(width);
    result.length = width + 1;
    return result;
}

std::uint64_t load_word(View input) {
    std::uint64_t word = 0;
    for (std::size_t i = 0; i < input.size(); ++i) {
        word |= static_cast<std::uint64_t>(input[i]) << (8 * i);
    }
    return word;
}

class Sponge {
public:
    explicit Sponge(Strength strength, bool reduced = false) : rate_(rate(strength)), reduced_(reduced) {}

    void absorb(View input) {
        if (offset_ != 0) {
            const auto count = std::min(input.size(), rate_ - offset_);
            for (const auto byte : input.first(count)) {
                xor_byte(offset_++, byte);
            }
            if (offset_ != rate_) {
                return;
            }
            permute();
            offset_ = 0;
            input = input.subspan(count);
        }
        while (input.size() >= rate_) {
            for (std::size_t lane = 0; lane < rate_ / 8; ++lane) {
                lanes_[lane] ^= load_word(input.subspan(lane * 8, 8));
            }
            permute();
            input = input.subspan(rate_);
        }
        for (const auto byte : input) {
            xor_byte(offset_++, byte);
        }
    }

    void bytepad_end() {
        if (offset_ != 0) {
            // The virtual zero bytes leave the remaining rate lanes unchanged.
            permute();
            offset_ = 0;
        }
    }

    void finish(std::uint8_t domain, std::span<std::uint8_t> output) {
        xor_byte(offset_, domain);
        xor_byte(rate_ - 1, 0x80);
        while (!output.empty()) {
            permute();
            const auto count = std::min(output.size(), rate_);
            for (std::size_t i = 0; i < count; ++i) {
                output[i] = static_cast<std::uint8_t>(lanes_[i / 8] >> (8 * (i % 8)));
            }
            output = output.subspan(count);
        }
    }

private:
    void xor_byte(std::size_t at, std::uint8_t byte) {
        lanes_[at / 8] ^= static_cast<std::uint64_t>(byte) << (8 * (at % 8));
    }

    void permute() {
        if (reduced_) {
            keccak::permute12(lanes_);
        } else {
            keccak::permute(lanes_);
        }
    }

    keccak::State lanes_{};
    std::size_t offset_ = 0;
    std::size_t rate_;
    bool reduced_;
};

void absorb_string(Sponge& sponge, View input) {
    sponge.absorb(encode(bit_count(input.size()), true).bytes());
    sponge.absorb(input);
}

Sponge customized(Strength strength, View name, View custom) {
    Sponge result(strength);
    result.absorb(encode(rate(strength), true).bytes());
    absorb_string(result, name);
    absorb_string(result, custom);
    result.bytepad_end();
    return result;
}

Bytes read(Sponge& sponge, std::uint8_t domain, std::size_t length) {
    Bytes result(length);
    sponge.finish(domain, result);
    return result;
}

void absorb_output_length(Sponge& sponge, Output mode, std::size_t length) {
    sponge.absorb(encode(mode == Output::fixed ? bit_count(length) : 0, false).bytes());
}

void require_positive(std::size_t length) {
    if (length == 0) {
        throw std::invalid_argument("output length must be positive");
    }
}

using AsconState = std::array<std::uint64_t, 5>;

void ascon_permute(AsconState& state) {
    auto [a, b, c, d, e] = state;
    for (unsigned round = 0; round < 12; ++round) {
        c ^= ((15 - round) << 4) | round;
        a ^= e;
        e ^= d;
        c ^= b;
        const auto t0 = a ^ (~b & c);
        const auto t1 = b ^ (~c & d);
        const auto t2 = c ^ (~d & e);
        const auto t3 = d ^ (~e & a);
        const auto t4 = e ^ (~a & b);
        a = t0 ^ t4;
        b = t1 ^ t0;
        c = ~t2;
        d = t3 ^ t2;
        e = t4;
        a ^= std::rotr(a, 19) ^ std::rotr(a, 28);
        b ^= std::rotr(b, 61) ^ std::rotr(b, 39);
        c ^= std::rotr(c, 1) ^ std::rotr(c, 6);
        d ^= std::rotr(d, 10) ^ std::rotr(d, 17);
        e ^= std::rotr(e, 7) ^ std::rotr(e, 41);
    }
    state = {a, b, c, d, e};
}

Bytes ascon(View message, std::uint64_t iv, std::size_t length) {
    AsconState state = {iv, 0, 0, 0, 0};
    ascon_permute(state);
    while (message.size() >= 8) {
        state[0] ^= load_word(message.first(8));
        ascon_permute(state);
        message = message.subspan(8);
    }
    state[0] ^= load_word(message) ^ (std::uint64_t{1} << (8 * message.size()));

    Bytes output(length);
    for (std::size_t offset = 0; offset < length;) {
        ascon_permute(state);
        const auto count = std::min<std::size_t>(8, length - offset);
        for (std::size_t i = 0; i < count; ++i) {
            output[offset + i] = static_cast<std::uint8_t>(state[0] >> (8 * i));
        }
        offset += count;
    }
    return output;
}

}  // namespace

Bytes cshake(Strength strength, View message, View name, View custom, std::size_t length) {
    const bool is_shake = name.empty() && custom.empty();
    auto sponge = is_shake ? Sponge(strength) : customized(strength, name, custom);
    sponge.absorb(message);
    return read(sponge, is_shake ? 0x1f : 0x04, length);
}

Bytes kmac(Strength strength, Output mode, View key, View message, View custom, std::size_t length) {
    auto sponge = customized(strength, text("KMAC"), custom);
    sponge.absorb(encode(rate(strength), true).bytes());
    absorb_string(sponge, key);
    sponge.bytepad_end();
    sponge.absorb(message);
    absorb_output_length(sponge, mode, length);
    return read(sponge, 0x04, length);
}

Bytes tuplehash(Strength strength, Output mode, std::span<const View> items, View custom, std::size_t length) {
    auto sponge = customized(strength, text("TupleHash"), custom);
    for (const auto item : items) {
        absorb_string(sponge, item);
    }
    absorb_output_length(sponge, mode, length);
    return read(sponge, 0x04, length);
}

Bytes parallelhash(Strength strength, Output mode, View message, std::size_t block_size, View custom,
                   std::size_t length) {
    if (block_size == 0) {
        throw std::invalid_argument("block size must be positive");
    }
    auto root = customized(strength, text("ParallelHash"), custom);
    root.absorb(encode(block_size, true).bytes());
    std::array<std::uint8_t, 64> buffer;
    const auto chaining = std::span(buffer).first(chaining_bytes(strength));
    std::uint64_t count = 0;
    while (!message.empty()) {
        const auto size = std::min(message.size(), block_size);
        Sponge leaf(strength);
        leaf.absorb(message.first(size));
        leaf.finish(0x1f, chaining);
        root.absorb(chaining);
        message = message.subspan(size);
        ++count;
    }
    root.absorb(encode(count, false).bytes());
    absorb_output_length(root, mode, length);
    return read(root, 0x04, length);
}

Bytes turboshake(Strength strength, View message, std::uint8_t domain, std::size_t length) {
    require_positive(length);
    if (domain == 0 || domain >= 0x80) {
        throw std::invalid_argument("TurboSHAKE domain must be in 1..127");
    }
    Sponge sponge(strength, true);
    sponge.absorb(message);
    return read(sponge, domain, length);
}

Bytes kangarootwelve(Strength strength, View message, View custom, std::size_t length) {
    require_positive(length);
    constexpr std::size_t block_size = 8192;
    const auto custom_length = encode(custom.size(), false, true);
    Sponge root(strength, true), leaf(strength, true);
    std::size_t root_space = block_size, leaf_size = 0;
    std::uint64_t leaves = 0;
    bool tree = false;
    std::array<std::uint8_t, 64> buffer;
    const auto chaining = std::span(buffer).first(chaining_bytes(strength));

    const auto finish_leaf = [&] {
        leaf.finish(0x0b, chaining);
        root.absorb(chaining);
        leaf = Sponge(strength, true);
        leaf_size = 0;
        ++leaves;
    };
    for (auto part : {message, custom, custom_length.bytes()}) {
        if (root_space != 0) {
            const auto size = std::min(root_space, part.size());
            root.absorb(part.first(size));
            part = part.subspan(size);
            root_space -= size;
        }
        if (!part.empty() && !tree) {
            constexpr std::array<std::uint8_t, 8> divider = {3, 0, 0, 0, 0, 0, 0, 0};
            root.absorb(divider);
            tree = true;
        }
        while (!part.empty()) {
            const auto size = std::min(block_size - leaf_size, part.size());
            leaf.absorb(part.first(size));
            part = part.subspan(size);
            leaf_size += size;
            if (leaf_size == block_size) {
                finish_leaf();
            }
        }
    }
    if (!tree) {
        return read(root, 0x07, length);
    }
    if (leaf_size != 0) {
        finish_leaf();
    }
    root.absorb(encode(leaves, false, true).bytes());
    constexpr std::array<std::uint8_t, 2> terminator = {0xff, 0xff};
    root.absorb(terminator);
    return read(root, 0x06, length);
}

Bytes ascon_hash256(View message) {
    return ascon(message, 0x0000080100cc0002, 32);
}

Bytes ascon_xof128(View message, std::size_t length) {
    require_positive(length);
    return ascon(message, 0x0000080000cc0003, length);
}

}  // namespace abc::sponge
