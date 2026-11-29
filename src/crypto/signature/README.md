# Digital signatures

[Cryptography catalog](../README.md)

A signature binds exact message bytes to a signing key and permits public
verification. Artifact signing, identity assertions and protocol handshakes
also need an authenticated association between the verification key and
its owner. Key provenance, revocation, encoding and the application domain
remain part of the enclosing system.

| Profile | Interface and selection |
| --- | --- |
| [Pure Ed25519](ed25519/README.md) | 32-byte public key and 64-byte signature. Choose when the protocol requires Pure Ed25519 and supports ABC's strict verification policy. |
| [Deterministic ECDSA P-256/SHA-256](ecdsa-p256-sha256/README.md) | SEC 1 public point and a 64-byte fixed-width signature. Match the protocol's DER or raw representation and S policy explicitly. |
| [Pure deterministic ML-DSA-65](ml-dsa-65/README.md) | FIPS 204 post-quantum signature with a 1,952-byte public key, 3,309-byte signature and an optional context. Check record and certificate size budgets. |

Where multiple suites are possible, the protocol or signed envelope
should bind the selected algorithm and message interpretation. Use each
SDK's conformance evidence for key import, strict decoding, negative
tests and runtime scope. Benchmarks distinguish signing, verification,
message size and key import. [Qualification matrix](../../../docs/plan/multi-language-qualification.md) · [Benchmark guide](../../../tools/benchmarks/README.md)
