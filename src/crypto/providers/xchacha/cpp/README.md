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
python -B src/crypto/providers/xchacha/c/check.py --language cpp --ubsan
```

The checker compiles the C core as C11 and exercises the typed facade with a
separate C++20 executable. Both lanes use the same OpenSSL EVP cryptographic
provider. See the C guide for message bounds and temporary storage behavior.

## 繁體中文

C++20 介面以唯讀 `std::span` 傳入位元組，並回傳擁有資料的容器。`xor_stream`
接受 32 位元起始區塊計數器，`seal` 會附上 16 位元組標籤，`open` 認證失敗會
回傳空的 `std::optional`。長度或計數器無效時會拋出 `std::invalid_argument`，
而底層執行錯誤以 `std::runtime_error` 表示。C++ 測試使用獨立的呼叫端，
底層與 C 測試共用同一個 OpenSSL EVP provider。
