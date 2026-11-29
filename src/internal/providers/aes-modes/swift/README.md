# Swift AES modes

[AES mode provider](../README.md) · [Shared C core](../c/README.md)

Select the individual algorithm product from the
[AbcCrypto package](../../../../crypto/Package.swift). The Swift SDK accepts
`[UInt8]` inputs, returns owned byte arrays, and uses errors for invalid
parameters or backend failures. An authenticated open with an invalid
packet returns `nil`. CMAC exposes `authenticate`.

The package links OpenSSL 3 through `pkg-config libcrypto`. On macOS with
Homebrew OpenSSL, set `PKG_CONFIG_PATH` to include
`$(brew --prefix openssl@3)/lib/pkgconfig`.

```sh
python -B -m tools.compatibility.portfolio.aes_modes_native --language swift
python -B -m tools.compatibility.portfolio.aes_modes_native --language swift --benchmark
```

Both commands use a temporary independent SwiftPM consumer of the public
products. The benchmark includes the ownership and bridging costs of the
one-shot Swift API.
