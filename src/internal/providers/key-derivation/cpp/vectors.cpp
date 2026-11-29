#include "kdf/kbkdf-ctr-hmac-sha256/impl/cpp/kbkdf_ctr_hmac_sha256.hpp"
#include "kdf/kbkdf-ctr-hmac-sha384/impl/cpp/kbkdf_ctr_hmac_sha384.hpp"
#include "kdf/kbkdf-ctr-hmac-sha512/impl/cpp/kbkdf_ctr_hmac_sha512.hpp"
#include "kdf/kbkdf-ctr-hmac-sha3-256/impl/cpp/kbkdf_ctr_hmac_sha3_256.hpp"
#include "kdf/onestep-sha256/impl/cpp/onestep_sha256.hpp"
#include "kdf/onestep-sha384/impl/cpp/onestep_sha384.hpp"
#include "kdf/onestep-sha512/impl/cpp/onestep_sha512.hpp"
#include "kdf/onestep-sha3-256/impl/cpp/onestep_sha3_256.hpp"
#include "kdf/onestep-hmac-sha256/impl/cpp/onestep_hmac_sha256.hpp"
#include "kdf/onestep-hmac-sha384/impl/cpp/onestep_hmac_sha384.hpp"
#include "kdf/onestep-hmac-sha512/impl/cpp/onestep_hmac_sha512.hpp"
#include "kdf/onestep-hmac-sha3-256/impl/cpp/onestep_hmac_sha3_256.hpp"
#include "kdf/x963kdf-sha256/impl/cpp/x963kdf_sha256.hpp"
#include "kdf/x963kdf-sha384/impl/cpp/x963kdf_sha384.hpp"
#include "kdf/x963kdf-sha512/impl/cpp/x963kdf_sha512.hpp"
#include "kdf/x963kdf-sha3-256/impl/cpp/x963kdf_sha3_256.hpp"
#include "kdf/tls13-expand-label-sha256/impl/cpp/tls13_expand_label_sha256.hpp"
#include "kdf/tls13-expand-label-sha384/impl/cpp/tls13_expand_label_sha384.hpp"
#include "kdf/kbkdf-kmac128/impl/cpp/kbkdf_kmac128.hpp"
#include "kdf/kbkdf-kmac256/impl/cpp/kbkdf_kmac256.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <fstream>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using abc::key_derivation::Bytes;
using abc::key_derivation::View;

struct Input {
    View secret, info, salt, label;
    std::size_t length;
};

struct Entry {
    std::string_view name;
    Bytes (*derive)(const Input&);
};

constexpr std::array profiles = {
    Entry{"kbkdf-ctr-hmac-sha256", [](const Input& in) { return abc::kbkdf_ctr_hmac_sha256::derive(in.secret, in.info, in.length); }},
    Entry{"kbkdf-ctr-hmac-sha384", [](const Input& in) { return abc::kbkdf_ctr_hmac_sha384::derive(in.secret, in.info, in.length); }},
    Entry{"kbkdf-ctr-hmac-sha512", [](const Input& in) { return abc::kbkdf_ctr_hmac_sha512::derive(in.secret, in.info, in.length); }},
    Entry{"kbkdf-ctr-hmac-sha3-256", [](const Input& in) { return abc::kbkdf_ctr_hmac_sha3_256::derive(in.secret, in.info, in.length); }},
    Entry{"onestep-sha256", [](const Input& in) { return abc::onestep_sha256::derive(in.secret, in.info, in.length); }},
    Entry{"onestep-sha384", [](const Input& in) { return abc::onestep_sha384::derive(in.secret, in.info, in.length); }},
    Entry{"onestep-sha512", [](const Input& in) { return abc::onestep_sha512::derive(in.secret, in.info, in.length); }},
    Entry{"onestep-sha3-256", [](const Input& in) { return abc::onestep_sha3_256::derive(in.secret, in.info, in.length); }},
    Entry{"onestep-hmac-sha256", [](const Input& in) { return abc::onestep_hmac_sha256::derive(in.secret, in.info, in.salt, in.length); }},
    Entry{"onestep-hmac-sha384", [](const Input& in) { return abc::onestep_hmac_sha384::derive(in.secret, in.info, in.salt, in.length); }},
    Entry{"onestep-hmac-sha512", [](const Input& in) { return abc::onestep_hmac_sha512::derive(in.secret, in.info, in.salt, in.length); }},
    Entry{"onestep-hmac-sha3-256", [](const Input& in) { return abc::onestep_hmac_sha3_256::derive(in.secret, in.info, in.salt, in.length); }},
    Entry{"x963kdf-sha256", [](const Input& in) { return abc::x963kdf_sha256::derive(in.secret, in.info, in.length); }},
    Entry{"x963kdf-sha384", [](const Input& in) { return abc::x963kdf_sha384::derive(in.secret, in.info, in.length); }},
    Entry{"x963kdf-sha512", [](const Input& in) { return abc::x963kdf_sha512::derive(in.secret, in.info, in.length); }},
    Entry{"x963kdf-sha3-256", [](const Input& in) { return abc::x963kdf_sha3_256::derive(in.secret, in.info, in.length); }},
    Entry{"tls13-expand-label-sha256", [](const Input& in) { return abc::tls13_expand_label_sha256::derive(in.secret, in.label, in.info, in.length); }},
    Entry{"tls13-expand-label-sha384", [](const Input& in) { return abc::tls13_expand_label_sha384::derive(in.secret, in.label, in.info, in.length); }},
    Entry{"kbkdf-kmac128", [](const Input& in) { return abc::kbkdf_kmac128::derive(in.secret, in.label, in.info, in.length); }},
    Entry{"kbkdf-kmac256", [](const Input& in) { return abc::kbkdf_kmac256::derive(in.secret, in.label, in.info, in.length); }},
};

std::vector<std::string_view> split(std::string_view line) {
    std::vector<std::string_view> cells;
    auto end = line.find('|');
    while (end != std::string_view::npos) {
        cells.push_back(line.substr(0, end));
        line.remove_prefix(end + 1);
        end = line.find('|');
    }
    cells.push_back(line);
    return cells;
}

std::size_t number(std::string_view source, int base = 10) {
    std::size_t value = 0;
    const auto [end, error] = std::from_chars(source.data(), source.data() + source.size(), value, base);
    if (error != std::errc{} || end != source.data() + source.size()) {
        throw std::runtime_error("invalid fixture number");
    }
    return value;
}

Bytes hex(std::string_view encoded) {
    if (encoded.size() % 2 != 0) {
        throw std::runtime_error("incomplete fixture byte");
    }
    Bytes result;
    result.reserve(encoded.size() / 2);
    for (std::size_t i = 0; i < encoded.size(); i += 2) {
        result.push_back(static_cast<std::uint8_t>(number(encoded.substr(i, 2), 16)));
    }
    return result;
}

bool matches(const Entry& entry, const Input& input, std::string_view expected) {
    Bytes actual;
    try {
        actual = entry.derive(input);
    } catch (const std::invalid_argument&) {
        return expected == "!";
    }
    return expected != "!" && actual == hex(expected);
}

void vectors(const char* path) {
    std::ifstream fixture(path);
    if (!fixture) {
        throw std::runtime_error("cannot open fixture");
    }
    std::size_t total = 0, line_number = 0;
    for (std::string line; std::getline(fixture, line);) {
        ++line_number;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty() || line.starts_with('#')) {
            continue;
        }
        const auto fields = split(line);
        if (fields.size() != 7) {
            throw std::runtime_error("invalid fixture row");
        }
        const auto entry = std::ranges::find(profiles, fields[0], &Entry::name);
        if (entry == profiles.end()) {
            throw std::runtime_error("unknown profile");
        }
        const auto secret = hex(fields[1]), info = hex(fields[2]);
        const auto salt = hex(fields[3]), label = hex(fields[4]);
        if (!matches(*entry, {secret, info, salt, label, number(fields[5])}, fields[6])) {
            throw std::runtime_error("KDF mismatch for " + std::string(entry->name) + " at line " +
                                     std::to_string(line_number));
        }
        ++total;
    }
    if (total == 0 || !fixture.eof()) {
        throw std::runtime_error("fixture contains no usable vectors");
    }
    std::cout << "passed " << total << " vectors\n";
}

View view(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

void benchmark() {
    using Clock = std::chrono::steady_clock;
    const auto info = view("ABC benchmark context"), label = view("ABC benchmark");
    const Bytes salt(32, 0xa5);
    std::array<std::uint8_t, 48> public_secret;
    std::iota(public_secret.begin(), public_secret.end(), std::uint8_t{0});
    unsigned checksum = 0;
    std::cout << "profile,size,repetitions,elapsed_ns\n";
    for (const auto& entry : profiles) {
        const auto secret = View(public_secret).first(entry.name == "tls13-expand-label-sha384" ? 48 : 32);
        for (std::size_t size : {32, 64, 1024}) {
            const Input input{secret, info, salt, label, size};
            for (unsigned i = 0; i < 3; ++i) {
                checksum += entry.derive(input)[0];
            }
            const auto start = Clock::now();
            unsigned count = 0;
            auto elapsed = Clock::duration::zero();
            do {
                checksum += entry.derive(input)[0];
                ++count;
                elapsed = Clock::now() - start;
            } while (elapsed < std::chrono::milliseconds(50));
            std::cout << entry.name << ',' << size << ',' << count << ','
                      << std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count() << '\n';
        }
    }
    std::cerr << "benchmark checksum " << checksum << '\n';
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: key-derivation-kat <fixture | --benchmark>\n";
        return 2;
    }
    try {
        if (std::string_view(argv[1]) == "--benchmark") {
            benchmark();
        } else {
            vectors(argv[1]);
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
