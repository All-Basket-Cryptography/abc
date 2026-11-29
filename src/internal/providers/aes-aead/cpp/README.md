# AES authenticated encryption in C++

[Provider index](../README.md) · [Public C++ header](aes_aead.hpp) · [Shared native C provider](../c/README.md) · [Vectors](../vectors.txt)

The C++20 facade offers a typed `abc::aes_aead::Profile` and takes
`std::span<const unsigned char>` inputs. It calls the ABC C11 OpenSSL
EVP implementation, with the same nonce, tag and message limits.
`seal` returns a new vector containing ciphertext followed by its tag.
`open` returns `std::nullopt` on authentication failure. Invalid parameters
throw `std::invalid_argument`; provider and allocation failures propagate as
exceptions. Each encryption key requires a distinct nonce for each seal.

The native test builds the C ABI as C11, then compiles and links a separate
C++20 fixture runner against the typed API. It uses the same OpenSSL provider
as C, so the two lanes exercise two language interfaces to that provider.

```sh
python -B src/internal/providers/aes-aead/c/check.py --language cpp --ubsan
```
