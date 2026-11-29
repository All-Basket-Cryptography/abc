#include "extended.hpp"
#include "../../../../crypto/hash/sha224/impl/cpp/sha224.hpp"
#include "../../../../crypto/hash/sha384/impl/cpp/sha384.hpp"
#include "../../../../crypto/hash/sha512-224/impl/cpp/sha512_224.hpp"
#include "../../../../crypto/hash/sha512-256/impl/cpp/sha512_256.hpp"
#include "../../../../crypto/hash/sha3-224/impl/cpp/sha3_224.hpp"
#include "../../../../crypto/hash/sha3-384/impl/cpp/sha3_384.hpp"
#include "../../../../crypto/hash/sha3-512/impl/cpp/sha3_512.hpp"
#include "../../../../crypto/hash/shake128/impl/cpp/shake128.hpp"
#include "../../../../crypto/hash/blake2s/impl/cpp/blake2s.hpp"
#include "../../../../crypto/mac/hmac-sha384/impl/cpp/hmac_sha384.hpp"
#include "../../../../crypto/mac/hmac-sha512/impl/cpp/hmac_sha512.hpp"
#include "../../../../crypto/mac/hmac-sha3-256/impl/cpp/hmac_sha3_256.hpp"
#include "../../../../crypto/mac/hmac-sha3-512/impl/cpp/hmac_sha3_512.hpp"
#include "../../../../crypto/kdf/hkdf-sha384/impl/cpp/hkdf_sha384.hpp"
#include "../../../../crypto/kdf/hkdf-sha512/impl/cpp/hkdf_sha512.hpp"
#include "../../../../crypto/kdf/pbkdf2-hmac-sha384/impl/cpp/pbkdf2_hmac_sha384.hpp"
#include "../../../../crypto/kdf/pbkdf2-hmac-sha512/impl/cpp/pbkdf2_hmac_sha512.hpp"
#include "../../../../crypto/cipher/aes128/impl/cpp/aes128.hpp"
#include "../../../../crypto/cipher/aes192/impl/cpp/aes192.hpp"
#include "../../../../crypto/aead/aes128-gcm/impl/cpp/aes128_gcm.hpp"

#include <charconv>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <system_error>

using namespace abc::extended;
using Fields = std::array<std::string_view, 11>;

namespace {

Fields parse(std::string_view line) {
    Fields result{};
    for (std::size_t i = 0; i < result.size(); ++i) {
        const auto offset = line.find('|');
        if ((offset == line.npos) != (i == result.size() - 1)) {
            throw std::invalid_argument("incorrect fixture field count");
        }
        result[i] = line.substr(0, offset);
        if (offset != line.npos) {
            line.remove_prefix(offset + 1);
        }
    }
    return result;
}

std::size_t number(std::string_view field) {
    if (field.empty()) {
        return 0;
    }
    std::size_t value;
    const auto end = field.data() + field.size();
    const auto result = std::from_chars(field.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end) {
        throw std::invalid_argument("invalid integer field");
    }
    return value;
}

unsigned digit(char ch) {
    if (ch >= '0' && ch <= '9') {
        return static_cast<unsigned>(ch - '0');
    }
    if (ch >= 'a' && ch <= 'f') {
        return static_cast<unsigned>(ch - 'a') + 10;
    }
    throw std::invalid_argument("invalid hex digit");
}

Bytes bytes(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("odd hex length");
    }
    Bytes output(hex.size() / 2);
    for (std::size_t i = 0; i < output.size(); ++i) {
        output[i] = static_cast<Byte>(digit(hex[2 * i]) * 16 + digit(hex[2 * i + 1]));
    }
    return output;
}

Bytes block_bytes(const Block& block) { return Bytes(block.begin(), block.end()); }

std::optional<Bytes> execute(Profile profile, const Fields& fields) {
    const auto key = bytes(fields[2]), input = bytes(fields[3]), salt = bytes(fields[4]), info = bytes(fields[5]);
    const auto nonce = bytes(fields[6]), aad = bytes(fields[7]);
    const auto operation = fields[1];
    switch (profile) {
    case Profile::sha224:
        if (operation == "hash") return abc::sha224::digest(input);
        break;
    case Profile::sha384:
        if (operation == "hash") return abc::sha384::digest(input);
        break;
    case Profile::sha512_224:
        if (operation == "hash") return abc::sha512_224::digest(input);
        break;
    case Profile::sha512_256:
        if (operation == "hash") return abc::sha512_256::digest(input);
        break;
    case Profile::sha3_224:
        if (operation == "hash") return abc::sha3_224::digest(input);
        break;
    case Profile::sha3_384:
        if (operation == "hash") return abc::sha3_384::digest(input);
        break;
    case Profile::sha3_512:
        if (operation == "hash") return abc::sha3_512::digest(input);
        break;
    case Profile::shake128:
        if (operation == "hash") return abc::shake128::digest(input, number(fields[9]));
        break;
    case Profile::blake2s:
        if (operation == "hash") return abc::blake2s::digest(input);
        break;
    case Profile::hmac_sha384:
        if (operation == "mac") return abc::hmac_sha384::authenticate(key, input);
        break;
    case Profile::hmac_sha512:
        if (operation == "mac") return abc::hmac_sha512::authenticate(key, input);
        break;
    case Profile::hmac_sha3_256:
        if (operation == "mac") return abc::hmac_sha3_256::authenticate(key, input);
        break;
    case Profile::hmac_sha3_512:
        if (operation == "mac") return abc::hmac_sha3_512::authenticate(key, input);
        break;
    case Profile::hkdf_sha384:
        if (operation == "derive") return abc::hkdf_sha384::derive(key, salt, info, number(fields[9]));
        break;
    case Profile::hkdf_sha512:
        if (operation == "derive") return abc::hkdf_sha512::derive(key, salt, info, number(fields[9]));
        break;
    case Profile::pbkdf2_hmac_sha384:
        if (operation == "derive") return abc::pbkdf2_hmac_sha384::derive(key, salt, number(fields[8]), number(fields[9]));
        break;
    case Profile::pbkdf2_hmac_sha512:
        if (operation == "derive") return abc::pbkdf2_hmac_sha512::derive(key, salt, number(fields[8]), number(fields[9]));
        break;
    case Profile::aes128:
        if (operation == "encrypt") return block_bytes(abc::aes128::encrypt(key, input));
        if (operation == "decrypt") return block_bytes(abc::aes128::decrypt(key, input));
        break;
    case Profile::aes192:
        if (operation == "encrypt") return block_bytes(abc::aes192::encrypt(key, input));
        if (operation == "decrypt") return block_bytes(abc::aes192::decrypt(key, input));
        break;
    case Profile::aes128_gcm:
        if (operation == "seal") return abc::aes128_gcm::seal(key, nonce, aad, input);
        if (operation == "open") return abc::aes128_gcm::open(key, nonce, aad, input);
        break;
    }
    throw std::invalid_argument("unknown operation");
}

template<class Function>
void rejects_parameters(Function call) {
    try {
        call();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("invalid parameters accepted");
}

void boundaries() {
    rejects_parameters([] { digest(Profile::sha224, {}, 27); });
    rejects_parameters([] { derive(Profile::hkdf_sha384, {}, {}, {}, 0, 255*48+1); });
    rejects_parameters([] { derive(Profile::pbkdf2_hmac_sha512, {}, {}, {}, 0, 16); });
    const std::array<Byte,16> key{};
    const std::array<Byte,12> nonce{};
    const std::array<Byte,15> short_tag{};
    rejects_parameters([&] { open(key, nonce, {}, short_tag); });
    rejects_parameters([&] { seal(key, View(nonce).first(11), {}, {}); });
}

}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) {
        std::cerr << "usage: vectors fixture [profile]\n";
        return 1;
    }
    std::ifstream fixture(argv[1]);
    if (!fixture) {
        std::cerr << "unable to read fixture\n";
        return 1;
    }
    std::size_t index = 0;
    std::map<std::string, std::size_t> count;
    try {
        for (std::string line; std::getline(fixture, line);) {
            ++index;
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (line.empty() || line.front() == '#') {
                continue;
            }
            const auto fields = parse(line);
            if (argc == 3 && fields.front() != argv[2]) {
                continue;
            }
            const auto profile = find_profile(fields.front());
            if (!profile) {
                throw std::invalid_argument("unknown profile");
            }
            const auto output = execute(*profile, fields);
            if (fields[10] == "!" ? output.has_value() || fields[1] != "open"
                                  : !output || *output != bytes(fields[10])) {
                throw std::runtime_error("unexpected vector result for " + std::string(fields.front()));
            }
            ++count[std::string(fields.front())];
        }
        if (!fixture.eof() || count.size() != (argc == 3 ? 1u : static_cast<unsigned>(ABC_EXT_PROFILE_COUNT))) {
            throw std::runtime_error("incomplete fixture coverage");
        }
        boundaries();
    } catch (const std::exception& error) {
        std::cerr << "failed at fixture line " << index << ": " << error.what() << '\n';
        return 1;
    }
    for (const auto& [profile, tests] : count) {
        std::cout << profile << ": " << tests << '\n';
    }
    std::cout << "C++ " << provider() << "; " << count.size() << " profiles passed\n";
}
