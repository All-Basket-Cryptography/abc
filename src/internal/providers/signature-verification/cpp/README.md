# C++ signature-verification adapter

The C++20 adapter passes read-only byte spans to the
[shared C implementation](../c/README.md). Link the shared C object and
OpenSSL 3 `libcrypto`. Use the public C++ header for the
[specific profile](../../../../crypto/signature/README.md).
