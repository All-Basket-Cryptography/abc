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
python -B src/crypto/providers/aes-aead/c/check.py --language cpp --ubsan
```

## 繁體中文

C++20 介面以型別化方案和唯讀 span 呼叫同一個 C/OpenSSL provider。
加密回傳新封包，驗證失敗回傳 `std::nullopt`，無效參數與 provider
失敗用例外表示。測試會分別編譯 C11 原生 ABI 和 C++20 呼叫端，
再用同一份向量重跑封包和錯誤語意。
