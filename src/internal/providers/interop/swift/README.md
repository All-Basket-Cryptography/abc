# Swift interop provider

[Interop profiles](../README.md) · [Swift adapter](Sources/AbcInterop/Interop.swift) · [C dependencies](../c/README.md)

Import the algorithm's own SwiftPM library product from the
`src/crypto` package. The SDKs use owned byte arrays and throw on invalid
parameters or OpenSSL errors. HOTP and TOTP return ASCII code bytes, with
leading zeroes where needed. The Swift product depends on the shared
`AbcInterop` C ABI adapter and libcrypto.

Install OpenSSL 3 and ensure `pkg-config --modversion libcrypto` finds it
before building on macOS. With Homebrew, add
`$(brew --prefix openssl@3)/lib/pkgconfig` to `PKG_CONFIG_PATH`. The
verification driver creates a separate SwiftPM consumer that imports the
20 public products.

```sh
python -B -m tools.compatibility.portfolio.interop_native --language swift
python -B -m tools.compatibility.portfolio.interop_native --language swift --benchmark
```
