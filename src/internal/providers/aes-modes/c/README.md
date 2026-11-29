# C AES modes

[AES mode provider](../README.md) · [C++ adapter](../cpp/README.md)

Compile `aes_modes.c` against OpenSSL 3 and link `libcrypto`. Include the
header for the selected algorithm from its `impl/c` directory.
`abc_aes_modes_capacity` gives the required output capacity. The operation
writes the actual length on success, which can be smaller for padded key
unwrapping. The caller retains ownership of every buffer. Authentication and
parameter errors preserve the output bytes and the reported length.

C obtains CBC, CTR, KW, KWP, XTS, and CMAC from OpenSSL EVP. The SIV
implementation composes EVP CMAC with CTR and compares the synthetic IV
before copying plaintext. The library clears its intermediate buffers.
[OpenSSL EVP AES](https://docs.openssl.org/3.0/man7/EVP_CIPHER-AES/) · [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297.html)

```sh
python -B -m tools.compatibility.portfolio.aes_modes_native --language c --ubsan
python -B -m tools.compatibility.portfolio.aes_modes_native --language c --benchmark
```

The replay compiles the per-algorithm public headers, checks published and
generated interoperability vectors, and exercises rejection and output
preservation. The benchmark includes the one-shot C calls and their native
provider context setup.
