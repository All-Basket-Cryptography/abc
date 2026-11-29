# OpenSSL signature-verification core

The C11 core supplies the shared RSA and ECDSA verification implementation for
the C, C++, and Swift [public SDKs](../../../../crypto/signature/README.md).
Compile `signature_verification.c` once and link it against OpenSSL 3
`libcrypto`. Applications should use the header for the selected profile.

The core checks the raw input sizes, validates the RSA modulus shape and ECDSA
public point, and prepares the provider key. It uses `EVP_DigestVerify` over
the original message. RSA-PSS configures the same digest for the message and
MGF1, with a salt length equal to the digest size. ECDSA converts fixed-width
`r || s` to DER for the provider and accepts both valid forms of `s`.

See OpenSSL's [raw key import](https://docs.openssl.org/3.5/man3/EVP_PKEY_fromdata/),
[RSA signature parameters](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-RSA/),
and [digest verification](https://docs.openssl.org/3.5/man3/EVP_DigestVerifyInit/).
