# Pure Ed25519

[Digital signatures](../README.md) · [Language implementations](impl/README.md)

Ed25519 is the Edwards-curve instance of EdDSA defined in RFC 8032.
The pure profile hashes the secret-derived signing material and message
as specified to compute a deterministic signature. ABC derives a 32-byte
public key from a 32-byte seed, signs raw message bytes and returns a
64-byte signature. The strict verification profile checks canonical
encodings of public point A and commitment R, excludes small-order A
and R, and checks the scalar S range. [RFC 8032 §5.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1) · [Bernstein et al., High-speed high-security signatures](https://ed25519.cr.yp.to/papers.html)

## Integration and trade-offs

Use this profile for artifact or protocol signatures where the
protocol specifies Pure Ed25519 and compatible point-validation
rules. Keep the seed and generated secret material private.
Sign the exact representation and domain specified by the protocol.
Ed25519ctx and Ed25519ph are separate wire and verification choices.
When using a provider with a key container, consult the language
entry for raw seed conversion or DER handling. Keep the distinct
Ed25519 and [X25519](../../agreement/x25519/README.md) key roles and
encodings explicit. [Rust API](impl/rust/README.md) · [RFC 8410 key containers](https://www.rfc-editor.org/rfc/rfc8410.html)

Deterministic signing avoids depending on a fresh nonce RNG per
message. Secure seed generation and secret handling remain necessary.
Short keys and signatures suit constrained records. Strict point
policy can reject edge-case inputs accepted under looser rules
elsewhere. Test agreement with the exact verifier requirements
before adopting the route.

## Evidence and measurements

The Rust leaf uses pinned `ed25519-dalek`, with RFC known-answer
tests and OpenSSL interoperability. The language suites document
noncanonical and small-order point cases and strict scalar checks.
The JVM models cover public decoding and cofactor arithmetic at
their stated scope. Exact provider and API refinement, optimized
target leakage and secret lifetime need additional evidence.
[JVM model](impl/java/Ed25519JvmModel.lean) · [RFC 8032 vectors](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1) · [Cross-language evidence](../../../../docs/plan/remaining-profiles-evidence.md#provider-and-runtime-evidence)

For a 1,024-byte message on Windows x64 with an Intel i7-12700K,
Node 24.12.0 and OpenSSL 3.5.4, the ABC OpenSSL-backed route
measured 65.1 µs median to sign and 233.2 µs median to verify, both
with key import. The corresponding Noble curves 2.4.0 routes
measured 403.3 µs and 909.1 µs. The verified operations have
different public-point policies as described in the report.
[Benchmark and reproduction](../../../../docs/plan/remaining-profiles-evidence.md#reproducible-performance-sample) · [Methodology](../../../../tools/benchmarks/README.md)
