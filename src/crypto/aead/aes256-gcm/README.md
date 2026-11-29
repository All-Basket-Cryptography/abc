# AES-256-GCM

[Authenticated encryption](../README.md) · [Language implementations](impl/README.md) · [Specification and proof](spec/README.md)

AES-256-GCM uses AES in counter mode for confidentiality. GHASH treats
associated data and ciphertext as separately padded blocks, then binds
their bit lengths in a final block. AES masks the resulting authenticator.
ABC fixes the profile at a 32-byte key, 12-byte nonce and full 16-byte
detached tag. This matches integrations that specify the corresponding GCM
parameters and can handle tag placement at the protocol boundary. [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Integration and trade-offs

The portable Rust seal operation encrypts in place and returns the tag.
Open checks the full tag before writing any plaintext. A rejected tag
preserves the original ciphertext. The Rust payload bound is
`(2^32 - 2) × 16` bytes, and AAD bits must fit a 64-bit field. Protocols
can impose much lower limits. Read the language entry before assuming
equivalent ownership and errors. Use a nonce allocation scheme that
remains unique per key across all senders, and integrate usage limits
and key rotation at the protocol layer. [Rust API](impl/rust/src/lib.rs) · [GCM usage requirements](https://csrc.nist.gov/pubs/sp/800/38/d/final)

GCM maps well to targets with AES and carry-less multiplication
instructions. Portable software can have a different performance
profile. ABC offers portable code and provider paths, including separate
[Node JavaScript](impl/javascript/README.md),
[Node TypeScript](impl/typescript/README.md) and
[accelerated Rust](impl/rust/accelerated/README.md) routes. Match the exact
target and provider when choosing. For a software-oriented IETF profile
with different wire bytes, see [ChaCha20-Poly1305](../chacha20-poly1305/README.md).

## Evidence and measurements

Pinned Charon extraction and Lean check the portable x86-64 Rust seal and
open composition, including the actual [AES-256](../../cipher/aes256/README.md)
key schedule and block encryption, CTR counter and byte order, GHASH,
tag comparison, and ciphertext preservation on rejection. The Rust
suite also exercises NIST GCM-AES256 example 5, empty input and all
128 single-bit changes to one tag. The proof assumes the declared
extraction and library models. Future work includes accelerated-provider
source correspondence, target leakage, key erasure and nonce allocation
at the protocol layer. [Proof replay](../../../../tools/verification/aes256-gcm/README.md) · [NIST worked examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf) · [McGrew and Viega's GCM analysis](https://eprint.iacr.org/2004/193)

On Windows x64 with an Intel Core i7-12700K, Node 24.12.0 and OpenSSL
3.5.4, the median seal for a 1,024-byte message and 25-byte AAD was
1,023.70/1,030.79 µs in portable JavaScript/TypeScript and 4.26/4.22 µs
through the respective Node provider entries. The direct Node OpenSSL
route measured 3.97 µs. The detached 16-byte tag is included in the
workload. Compare measured configurations within their platform.
[Performance evidence](../../../../docs/plan/portfolio-verification.md#measured-performance) · [Benchmark reproduction](../../../../tools/benchmarks/README.md)
