# Hash functions and extendable-output functions

[Cryptography index](../README.md)

Choose the algorithm and output length named by your protocol or file format.
A digest can check a file against a known reference and serve as an input to a
signature scheme. Authenticating data from an untrusted sender requires a
trusted digest reference, a signature, or a shared-key MAC. Password storage
uses a password KDF. [NIST hash functions](https://csrc.nist.gov/projects/hash-functions) · [ABC MACs](../mac/README.md) · [ABC KDFs](../kdf/README.md)

| Algorithm | Selection and API shape |
| --- | --- |
| [SHA-224](sha224/README.md) · [SHA-256](sha256/README.md) · [SHA-384](sha384/README.md) · [SHA-512](sha512/README.md) | FIPS SHA-2 digests of 28, 32, 48 and 64 bytes respectively. See each profile for one-shot and streaming coverage. |
| [SHA-512/224](sha512-224/README.md) · [SHA-512/256](sha512-256/README.md) | FIPS SHA-512/t with a variant-specific initial state and a 28- or 32-byte result. |
| [SHA3-224](sha3-224/README.md) · [SHA3-256](sha3-256/README.md) · [SHA3-384](sha3-384/README.md) · [SHA3-512](sha3-512/README.md) | FIPS SHA-3 fixed-output sponge functions with 28-, 32-, 48- and 64-byte results. |
| [SHAKE128](shake128/README.md) · [SHAKE256](shake256/README.md) | FIPS SHA-3 XOFs with caller-selected output lengths. See each profile for streaming support. |
| [BLAKE2s](blake2s/README.md) · [BLAKE2b](blake2b/README.md) | RFC 7693 sequential unkeyed profiles. Check the output-length contract in each API. |
| [Keccak-p[1600,24]](keccak-p1600/README.md) | Shared in-place permutation and rate-block absorption for SHA3-256 and SHAKE256. |

Each algorithm page links its language implementations and the available
proof, vector and performance evidence. FIPS 180-4 specifies SHA-2. FIPS 202
specifies the SHA-3 sponge, XOFs and shared permutation.
[FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) · [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html)

The qualification roadmap includes extending source correspondence to more
language and provider paths, completing the BLAKE2b functional proof, and
repeating performance and leakage checks on selected targets.
[Portfolio verification](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)
