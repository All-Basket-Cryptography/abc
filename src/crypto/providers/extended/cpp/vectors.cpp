#include "extended.hpp"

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

std::optional<Bytes> execute(Profile profile, const Fields& fields) {
    const auto key = bytes(fields[2]), input = bytes(fields[3]), salt = bytes(fields[4]), info = bytes(fields[5]);
    const auto nonce = bytes(fields[6]), aad = bytes(fields[7]);
    const auto operation = fields[1];
    if (operation == "hash") {
        return digest(profile, input, number(fields[9]));
    }
    if (operation == "mac") {
        return authenticate(profile, key, input);
    }
    if (operation == "derive") {
        return derive(profile, key, salt, info, number(fields[8]), number(fields[9]));
    }
    if (operation == "encrypt" || operation == "decrypt") {
        const auto output = operation == "encrypt" ? encrypt(profile, key, input) : decrypt(profile, key, input);
        return Bytes(output.begin(), output.end());
    }
    if (profile == Profile::aes128_gcm && operation == "seal") {
        return seal(key, nonce, aad, input);
    }
    if (profile == Profile::aes128_gcm && operation == "open") {
        return open(key, nonce, aad, input);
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
