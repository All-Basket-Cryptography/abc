# IETF ChaCha20-Poly1305

[Authenticated encryption](../README.md) · [Language implementations](impl/README.md) · [Specification and proof](spec/README.md)

This profile combines [ChaCha20](../../cipher/chacha20/README.md) with the
one-time [Poly1305](../../mac/poly1305/README.md) authenticator. Counter
zero yields the one-time MAC key. Counters 1 through `2^32 - 1` supply
the payload stream. Poly1305 authenticates the AAD and ciphertext with
independent zero padding to 16-byte boundaries and two little-endian
64-bit byte lengths. ABC uses a 32-byte key, 12-byte nonce and
16-byte detached tag. [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)

## Integration and trade-offs

The portable Rust `seal_in_place` returns a tag and
`open_in_place` checks it before decrypting. A wrong tag leaves caller
ciphertext unchanged. The payload is bounded by `(2^32 - 1) × 64`
bytes and by the application's protocol limits. Allocate a unique
nonce per key, bind the required metadata as AAD and account for the
peer's tag placement. Language entries document buffer and error behavior.
[Rust API](impl/rust/src/lib.rs) · [RFC test vector](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8.2)

Addition, XOR and rotation provide efficient software paths without
requiring dedicated AES instructions. Check the target and peer profile
before choosing. Repeated key/nonce pairs repeat both the encryption
stream and one-time authentication key. Key lifecycle and protocol
record limits belong to the application or protocol. For AES-based
wire interoperability, see [AES-256-GCM](../aes256-gcm/README.md).
[RFC 8439 security considerations](https://www.rfc-editor.org/rfc/rfc8439.html#section-4) · [Multi-user security analysis](https://eprint.iacr.org/2023/085)

## Evidence and measurements

Pinned Charon replay and Lean connect the x86-64 Rust seal and open to
the extracted ChaCha20 and incremental Poly1305 APIs. They check the
counter division, six ordered authentication updates, comparison of
all 16 tag bytes and caller ciphertext preservation after a rejected
tag. Rust tests include the published AEAD vector, changed data and
tag rejection. Separate research remains for the compilation boundary,
side-channel behavior, entropy and nonce management, key erasure and
proofs of other source routes. [Source replay](../../../../tools/verification/chacha20-poly1305/README.md) · [Bernstein's ChaCha design](https://cr.yp.to/papers.html#chacha) · [Bernstein's Poly1305-AES paper](https://doi.org/10.1007/11502760_3)

In the Windows x64 Intel i7-12700K and Node 24.12.0 paired Poly1305
update, median seal latency for a 1,024-byte message and 27-byte AAD
changed from 36.51 to 33.47 µs in JavaScript and 39.40 to 31.53 µs in
TypeScript. The report records results against baseline `d1b008c`,
source digests, paired samples and a Node OpenSSL reference. [Recorded samples](../../../../docs/status/poly1305-window-benchmark.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md#paired-poly1305-measurements)
