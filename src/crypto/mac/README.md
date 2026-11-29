# Message authentication codes

[Cryptography index](../README.md)

A message authentication code (MAC) lets parties sharing a secret check that
a message and tag agree. Authenticate the protocol-defined bytes, including
any context or sequence number the protocol binds. Check tags with the
protocol's comparison rule before acting on data. Replay prevention and
confidentiality require protocol support. [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104.html) · [RFC 8439 § 4](https://www.rfc-editor.org/rfc/rfc8439.html#section-4)

| Algorithm | Key contract and typical use |
| --- | --- |
| [HMAC-SHA-256](hmac-sha256/README.md) | Reusable secret key and 32-byte tag. Use for standardized keyed authentication and as the PRF in HKDF or PBKDF2. |
| [HMAC-SHA-384](hmac-sha384/README.md) · [HMAC-SHA-512](hmac-sha512/README.md) | Reusable secret key and a full 48- or 64-byte tag. Match the SHA-2 version required by the format. |
| [HMAC-SHA3-256](hmac-sha3-256/README.md) · [HMAC-SHA3-512](hmac-sha3-512/README.md) | HMAC with a SHA-3 hash and a full 32- or 64-byte tag. Match the protocol algorithm identifier. |
| [KMAC128](kmac128/README.md) · [KMAC256](kmac256/README.md) | cSHAKE-based keyed MAC with an encoded tag length and optional protocol customization. |
| [KMACXOF128](kmacxof128/README.md) · [KMACXOF256](kmacxof256/README.md) | Keyed extendable output for protocols that explicitly specify a KMACXOF PRF or tag. |
| [Poly1305](poly1305/README.md) | Fresh, unpredictable 32-byte key per message and 16-byte tag. ChaCha20-Poly1305 derives the key from a unique nonce. |
| AES-CMAC · [128](aes128-cmac/README.md) · [192](aes192-cmac/README.md) · [256](aes256-cmac/README.md) | AES-based authentication with a full 16-byte tag. Use the AES key width and exact bytes specified by the protocol. |
| AES-GMAC · [128](aes128-gmac/README.md) · [192](aes192-gmac/README.md) · [256](aes256-gmac/README.md) | AES-based authentication with a unique 12-byte nonce and a full 16-byte tag. |
| [HMAC-SHA1](hmac-sha1/README.md) · [HMAC-SM3](hmac-sm3/README.md) · [HMAC-RIPEMD160](hmac-ripemd160/README.md) | Byte-oriented HMAC for matching existing protocol identifiers. |
| [HMAC-SHA224](hmac-sha224/README.md) · [HMAC-SHA512/224](hmac-sha512-224/README.md) · [HMAC-SHA512/256](hmac-sha512-256/README.md) | HMAC using the dedicated SHA-2 digest variants. |
| [HMAC-SHA3-224](hmac-sha3-224/README.md) · [HMAC-SHA3-384](hmac-sha3-384/README.md) | SHA-3 HMAC with full 28- or 48-byte output. |

Each algorithm page links 11 language implementations and identifies the
tested provider paths and proof claims. Use [AEAD](../aead/README.md) when the
protocol needs confidentiality together with authentication. The remaining
qualification work includes source correspondence across the other language
paths, target leakage checks and secret-state erasure evidence.
[Portfolio verification](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)

The KMAC profiles follow Sections 4 and 8.4 of the December 2016 standard.
Their qualification report covers key framing, known answers, and workload
measurements. [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) · [Sponge qualification](../../../docs/plan/sponge-qualification.md)
