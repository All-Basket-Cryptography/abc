# C interop provider

[Interop profiles](../README.md) · [C ABI](interop.h) · [Consumer and benchmark driver](../../../../../tools/compatibility/portfolio/interop_native.py)

Include the header from the algorithm's public C SDK. Link the provider's
`interop.c` and `keccak_core.c` against OpenSSL 3 libcrypto. The latter
translation unit compiles the existing portable Keccak permutation. The
interop provider uses it with a 136-byte rate and the legacy `0x01`
suffix for Keccak-256. An application that already links the portable
Keccak C object can use that same object with `interop.c`.

Pass explicit byte views and exact output capacity. A zero-length input or
output may use a null pointer. The OTP SDKs fill six through eight ASCII
digits, including leading zeroes. The caller owns any C-string terminator.
Invalid parameters and provider failures leave caller-owned output unchanged.

OpenSSL supplies the digest, HMAC and PBKDF2 operations. HKDF uses provider HMAC
for the RFC 5869 extract and expand steps and accepts an empty salt or output.
The provider identifies unsupported digest names as provider failures.
[OpenSSL EVP digest API](https://docs.openssl.org/3.0/man3/EVP_DigestInit/) · [OpenSSL HMAC provider](https://docs.openssl.org/3.0/man7/EVP_MAC-HMAC/) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)

Install libcrypto headers and make them discoverable through pkg-config on
Unix. On Windows x64, load the repository environment before running Clang
and Python. Set `ABC_OPENSSL_INCLUDE` and `ABC_OPENSSL_LIBRARY` to the
headers and matching OpenSSL DLL. The consumer builds the matching import
library with `llvm-dlltool`.
[Windows storage and build environment](../../../../../tools/build/README.md#windows-local-storage)

```sh
python -B -m tools.compatibility.portfolio.interop_native --language c --ubsan
python -B -m tools.compatibility.portfolio.interop_native --language c --benchmark
```
