# Hash functions and extendable-output functions

[Cryptography index](../README.md)

Choose the algorithm and output length named by your protocol or file format.
A digest can check a file against a known reference and serve as an input to a
signature scheme. Authenticating data from an untrusted sender requires a
trusted digest reference, a signature, or a shared-key MAC. Password storage
uses a password KDF. [NIST hash functions](https://csrc.nist.gov/projects/hash-functions) · [ABC MACs](../mac/README.md) · [ABC KDFs](../kdf/README.md)

| Algorithm | Selection and API shape |
| --- | --- |
| [SHA-1](sha1/README.md) · [RIPEMD-160](ripemd160/README.md) | Legacy 20-byte digests for interoperability with existing formats. Select a modern digest for collision-sensitive designs. |
| [SM3](sm3/README.md) · [Keccak-256](keccak-256/README.md) | 32-byte digests with distinct transcripts. Keccak-256 uses the legacy domain byte required by Ethereum formats. |
| [SHA-224](sha224/README.md) · [SHA-256](sha256/README.md) · [SHA-384](sha384/README.md) · [SHA-512](sha512/README.md) | FIPS SHA-2 digests of 28, 32, 48 and 64 bytes respectively. See each profile for one-shot and streaming coverage. |
| [SHA-512/224](sha512-224/README.md) · [SHA-512/256](sha512-256/README.md) | FIPS SHA-512/t with a variant-specific initial state and a 28- or 32-byte result. |
| [SHA3-224](sha3-224/README.md) · [SHA3-256](sha3-256/README.md) · [SHA3-384](sha3-384/README.md) · [SHA3-512](sha3-512/README.md) | FIPS SHA-3 fixed-output sponge functions with 28-, 32-, 48- and 64-byte results. |
| [SHAKE128](shake128/README.md) · [SHAKE256](shake256/README.md) | FIPS SHA-3 XOFs with caller-selected output lengths. See each profile for streaming support. |
| [cSHAKE128](cshake128/README.md) · [cSHAKE256](cshake256/README.md) | Customizable SHAKE with byte-string domain separation. |
| [TupleHash128](tuplehash128/README.md) · [TupleHash256](tuplehash256/README.md) · [TupleHashXOF128](tuplehashxof128/README.md) · [TupleHashXOF256](tuplehashxof256/README.md) | Length-framed hashing for ordered tuples of byte strings. Fixed and XOF profiles use different length trailers. |
| [ParallelHash128](parallelhash128/README.md) · [ParallelHash256](parallelhash256/README.md) · [ParallelHashXOF128](parallelhashxof128/README.md) · [ParallelHashXOF256](parallelhashxof256/README.md) | Tree hashing with an explicit leaf size and fixed or extendable output. |
| [TurboSHAKE128](turboshake128/README.md) · [TurboSHAKE256](turboshake256/README.md) | 12-round Keccak XOFs with a bounded one-byte domain. |
| [KT128](kt128/README.md) · [KT256](kt256/README.md) | KangarooTwelve tree XOFs with 8,192-byte chunks and optional customization. |
| [Ascon-Hash256](ascon-hash256/README.md) · [Ascon-XOF128](ascon-xof128/README.md) | Lightweight 32-byte hashing and extendable output under the final NIST Ascon standard. |
| [BLAKE2s](blake2s/README.md) · [BLAKE2b](blake2b/README.md) | RFC 7693 sequential unkeyed profiles. Check the output-length contract in each API. |
| [Keccak-p[1600]](keccak-p1600/README.md) | Shared in-place permutation. Sponge profiles select all 24 or the last 12 rounds as specified. |

Each algorithm page links its language implementations and the available
proof, vector and performance evidence. FIPS 180-4 specifies SHA-2. FIPS 202
specifies the SHA-3 sponge, XOFs and shared permutation.
[FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) · [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html)

The sponge qualification report links the standards, native replay, Lean
proofs and performance procedure for cSHAKE, TupleHash, ParallelHash,
TurboSHAKE, KangarooTwelve and Ascon. [Sponge qualification](../../../docs/plan/sponge-qualification.md)

The qualification roadmap includes extending source correspondence to more
language and provider paths, completing the BLAKE2b functional proof, and
repeating performance and leakage checks on selected targets.
[Portfolio verification](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)
