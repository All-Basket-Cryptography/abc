# C++ AES modes

[AES mode provider](../README.md) · [Shared C core](../c/README.md)

Include the header for the selected algorithm from its `impl/cpp`
directory. Compile `aes_modes.cpp` as C++20, compile the provider
`../c/aes_modes.c` as C, and link both objects with OpenSSL 3
`libcrypto`.

The API takes byte spans and returns owned byte vectors. An authenticated
open returns `std::nullopt` if integrity verification fails. Invalid
parameters throw `std::invalid_argument` and provider failures throw
`std::runtime_error`. CMAC exposes `authenticate`.

```sh
python -B -m tools.compatibility.portfolio.aes_modes_native --language cpp --ubsan
python -B -m tools.compatibility.portfolio.aes_modes_native --language cpp --benchmark
```

The benchmark includes allocation and the call through the C++ public header.
