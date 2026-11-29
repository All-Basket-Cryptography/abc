# XChaCha20 and XChaCha20-Poly1305 in C++

[Provider index](../README.md) · [Public C++20 header](xchacha.hpp) · [Shared C/OpenSSL provider](../c/README.md) · [Shared vectors](../vectors.txt)

The `abc::xchacha` interface accepts read-only `std::span` byte views and returns
owned byte vectors. `xor_stream` takes an initial 32-bit block counter. `seal`
returns ciphertext followed by a full 16-byte tag. `open` returns an empty
`std::optional` for a short packet or invalid tag. Invalid input dimensions and
counter exhaustion raise `std::invalid_argument`. Provider errors raise
`std::runtime_error`. Use a unique 24-byte nonce for each message under a key,
with distinct keys for raw and authenticated encryption.

```sh
python -B src/internal/providers/xchacha/c/check.py --language cpp --ubsan
```

The checker compiles the C core as C11 and exercises the typed facade with a
separate C++20 executable. Both lanes use the same OpenSSL EVP cryptographic
provider. See the C guide for message bounds and temporary storage behavior.
