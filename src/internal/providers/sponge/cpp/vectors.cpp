#include "hash/cshake128/impl/cpp/cshake128.hpp"
#include "hash/cshake256/impl/cpp/cshake256.hpp"
#include "mac/kmac128/impl/cpp/kmac128.hpp"
#include "mac/kmac256/impl/cpp/kmac256.hpp"
#include "mac/kmacxof128/impl/cpp/kmacxof128.hpp"
#include "mac/kmacxof256/impl/cpp/kmacxof256.hpp"
#include "hash/tuplehash128/impl/cpp/tuplehash128.hpp"
#include "hash/tuplehash256/impl/cpp/tuplehash256.hpp"
#include "hash/tuplehashxof128/impl/cpp/tuplehashxof128.hpp"
#include "hash/tuplehashxof256/impl/cpp/tuplehashxof256.hpp"
#include "hash/parallelhash128/impl/cpp/parallelhash128.hpp"
#include "hash/parallelhash256/impl/cpp/parallelhash256.hpp"
#include "hash/parallelhashxof128/impl/cpp/parallelhashxof128.hpp"
#include "hash/parallelhashxof256/impl/cpp/parallelhashxof256.hpp"
#include "hash/turboshake128/impl/cpp/turboshake128.hpp"
#include "hash/turboshake256/impl/cpp/turboshake256.hpp"
#include "hash/kt128/impl/cpp/kt128.hpp"
#include "hash/kt256/impl/cpp/kt256.hpp"
#include "hash/ascon-hash256/impl/cpp/ascon_hash256.hpp"
#include "hash/ascon-xof128/impl/cpp/ascon_xof128.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using abc::sponge::Bytes;
using abc::sponge::View;

struct Case {
    View message, name, custom, key;
    std::span<const View> items;
    std::size_t block_size;
    std::uint8_t domain;
    std::size_t length;
};

struct Entry {
    std::string_view name;
    Bytes (*output)(const Case&);
};

constexpr std::array profiles = {
    Entry{"cshake128", [](const Case& c) { return abc::cshake128::digest(c.message, c.name, c.custom, c.length); }},
    Entry{"cshake256", [](const Case& c) { return abc::cshake256::digest(c.message, c.name, c.custom, c.length); }},
    Entry{"kmac128", [](const Case& c) { return abc::kmac128::authenticate(c.key, c.message, c.custom, c.length); }},
    Entry{"kmac256", [](const Case& c) { return abc::kmac256::authenticate(c.key, c.message, c.custom, c.length); }},
    Entry{"kmacxof128", [](const Case& c) { return abc::kmacxof128::authenticate(c.key, c.message, c.custom, c.length); }},
    Entry{"kmacxof256", [](const Case& c) { return abc::kmacxof256::authenticate(c.key, c.message, c.custom, c.length); }},
    Entry{"tuplehash128", [](const Case& c) { return abc::tuplehash128::digest(c.items, c.custom, c.length); }},
    Entry{"tuplehash256", [](const Case& c) { return abc::tuplehash256::digest(c.items, c.custom, c.length); }},
    Entry{"tuplehashxof128", [](const Case& c) { return abc::tuplehashxof128::digest(c.items, c.custom, c.length); }},
    Entry{"tuplehashxof256", [](const Case& c) { return abc::tuplehashxof256::digest(c.items, c.custom, c.length); }},
    Entry{"parallelhash128", [](const Case& c) { return abc::parallelhash128::digest(c.message, c.block_size, c.custom, c.length); }},
    Entry{"parallelhash256", [](const Case& c) { return abc::parallelhash256::digest(c.message, c.block_size, c.custom, c.length); }},
    Entry{"parallelhashxof128", [](const Case& c) { return abc::parallelhashxof128::digest(c.message, c.block_size, c.custom, c.length); }},
    Entry{"parallelhashxof256", [](const Case& c) { return abc::parallelhashxof256::digest(c.message, c.block_size, c.custom, c.length); }},
    Entry{"turboshake128", [](const Case& c) { return abc::turboshake128::digest(c.message, c.domain, c.length); }},
    Entry{"turboshake256", [](const Case& c) { return abc::turboshake256::digest(c.message, c.domain, c.length); }},
    Entry{"kt128", [](const Case& c) { return abc::kt128::digest(c.message, c.custom, c.length); }},
    Entry{"kt256", [](const Case& c) { return abc::kt256::digest(c.message, c.custom, c.length); }},
    Entry{"ascon-hash256", [](const Case& c) { return abc::ascon_hash256::digest(c.message); }},
    Entry{"ascon-xof128", [](const Case& c) { return abc::ascon_xof128::digest(c.message, c.length); }},
};

std::vector<std::string_view> split(std::string_view line, char separator) {
    std::vector<std::string_view> cells;
    auto end = line.find(separator);
    while (end != std::string_view::npos) {
        cells.push_back(line.substr(0, end));
        line.remove_prefix(end + 1);
        end = line.find(separator);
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

Bytes hex(std::string_view data) {
    if (data.size() % 2 != 0) {
        throw std::runtime_error("incomplete fixture byte");
    }
    Bytes bytes;
    bytes.reserve(data.size() / 2);
    for (std::size_t i = 0; i < data.size(); i += 2) {
        bytes.push_back(static_cast<std::uint8_t>(number(data.substr(i, 2), 16)));
    }
    return bytes;
}

bool matches(const Entry& entry, const Case& input, std::string_view expected) {
    Bytes actual;
    try {
        actual = entry.output(input);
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

    std::size_t count = 0, line_number = 0;
    for (std::string line; std::getline(fixture, line);) {
        ++line_number;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty() || line.starts_with('#')) {
            continue;
        }
        const auto fields = split(line, '|');
        if (fields.size() != 10) {
            throw std::runtime_error("invalid fixture row");
        }
        const auto entry = std::ranges::find(profiles, fields[0], &Entry::name);
        if (entry == profiles.end()) {
            throw std::runtime_error("unknown profile");
        }
        const auto message = hex(fields[1]), name = hex(fields[2]);
        const auto custom = hex(fields[3]), key = hex(fields[4]);
        std::vector<Bytes> item_storage;
        if (fields[5] != "-") {
            for (auto item : split(fields[5], ',')) {
                item_storage.push_back(hex(item));
            }
        }
        std::vector<View> items(item_storage.begin(), item_storage.end());
        const Case input{message, name, custom, key, items, number(fields[6]),
                         static_cast<std::uint8_t>(number(fields[7])), number(fields[8])};
        if (!matches(*entry, input, fields[9])) {
            throw std::runtime_error("vector mismatch for " + std::string(entry->name) + " at line "
                                     + std::to_string(line_number));
        }
        ++count;
    }

    if (count == 0 || !fixture.eof()) {
        throw std::runtime_error("fixture contains no usable vectors");
    }
    std::cout << "passed " << count << " vectors\n";
}

void benchmark() {
    using Clock = std::chrono::steady_clock;
    const std::string_view label = "ABC benchmark";
    const View custom(reinterpret_cast<const std::uint8_t*>(label.data()), label.size());
    const Bytes key(32, 0xa5);
    unsigned checksum = 0;
    std::cout << "profile,size,repetitions,elapsed_ns\n";
    for (const auto& entry : profiles) {
        for (std::size_t size : {64, 4096, 65536}) {
            Bytes message(size);
            for (std::size_t i = 0; i < size; ++i) {
                message[i] = static_cast<std::uint8_t>(i % 251);
            }
            const std::array<View, 1> items = {message};
            const Case input{message, {}, custom, key, items, 8192, 0x1f, 32};
            for (unsigned i = 0; i < 3; ++i) {
                checksum += entry.output(input)[0];
            }
            const auto start = Clock::now();
            unsigned count = 0;
            auto elapsed = Clock::duration::zero();
            do {
                checksum += entry.output(input)[0];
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
        std::cerr << "usage: sponge-kat <fixture | --benchmark>\n";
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
