# Swift signature-verification adapter

The internal Swift package passes byte-array storage to the
[shared C implementation](../c/README.md) for the duration of each call.
Swift Package Manager resolves OpenSSL 3 `libcrypto` through
`pkg-config`. Add the OpenSSL directory containing `libcrypto.pc` to
`PKG_CONFIG_PATH` when the system installs OpenSSL outside the default
search path.

Applications should select the Swift product for their
[specific profile](../../../../crypto/signature/README.md).
