# ML-KEM-768

[Key establishment](../README.md) · [Language implementations](impl/README.md) · [Specification and proof](spec/README.md)

ML-KEM-768 is the intermediate FIPS 203 parameter set for a
module-lattice-based key encapsulation mechanism. Key generation
produces matching encapsulation and decapsulation keys. Encapsulation
uses fresh randomness and returns a 1,088-byte ciphertext and a
32-byte shared secret. Decapsulation recovers a shared secret using
the holder's private material. A correctly sized ciphertext failing
the reencryption check takes the implicit-rejection path and produces
the designated fallback secret. [FIPS 203 and errata](https://csrc.nist.gov/pubs/fips/203/final) · [Kyber design history](https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf)

## Integration and trade-offs

The encapsulation key is 1,184 bytes. ABC Rust uses `public_key`,
`encapsulate` and `decapsulate` with the seed-based form of private
material (`d || z`, 64 bytes). The native C route provides a
2,400-byte expanded decapsulation key. Select the exact language
interface and the application's key container before integration.
The Rust SDK uses fresh provider randomness and reports entropy
failure. Its ciphertext length errors are distinct from implicit
rejection of an altered valid-width ciphertext. Confirm key and
protocol authentication outside the KEM. [RustCrypto-backed Rust SDK](impl/rust/README.md) · [Native C profile and vectors](spec/README.md) · [RFC 9935 key formats](https://www.rfc-editor.org/rfc/rfc9935.html)

The public key and ciphertext are larger than traditional X25519
public values. When evaluating post-quantum deployment, include
entropy availability, framing capacity, provider pinning and
failure behavior in the decision. Follow the protocol's combiner
and transcript rules if pairing with [X25519](../x25519/README.md).

## Evidence and measurements

Lean checks canonical packing and integer rounding, recompression
and exact cyclic error bounds for 4- and 10-bit coefficients.
Native C tests cover pinned public NIST ACVP samples, the RFC 9935
key example, implicit rejection and independent OpenSSL exchanges.
Rust release tests also cover public-key conformance, shared-secret
round trips and implicit rejection. Full ring arithmetic, sampling,
decapsulation correspondence, entropy and compiled leakage remain
separate research targets. [Coefficient proof](spec/README.md#coefficient-compression-proof) · [Pinned ACVP fixture](spec/acvp.json) · [Native C replay](../../../../tools/compatibility/portfolio/README.md#native-c-post-quantum-supplement)

On Windows x64 with an Intel i7-12700K, Node 24.12.0 and OpenSSL
3.5.4, the decapsulation workload starts from a 64-byte seed and
a 1,088-byte ciphertext. Median latency was 812.23 µs for the
JavaScript route, 816.02 µs for TypeScript and 60.00 µs for the
direct Node OpenSSL comparison. The report records the runner,
workload and sample ranges. Include key representation in any
comparison. [Recorded results](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md)
