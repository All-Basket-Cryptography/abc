# Key establishment

[Cryptography catalog](../README.md)

Key establishment produces secret material for an authenticated protocol.
ABC includes a Diffie–Hellman primitive and a post-quantum key-encapsulation
mechanism. Their key and message formats, interaction patterns and trust
assumptions differ.

| Profile | What crosses the wire | Deployment fit |
| --- | --- | --- |
| [X25519](x25519/README.md) | Each party contributes a 32-byte public value | An authenticated protocol specified for Curve25519 Diffie–Hellman |
| [ML-KEM-768](ml-kem-768/README.md) | A 1,184-byte encapsulation key and a 1,088-byte ciphertext | A protocol that specifies FIPS 203 ML-KEM-768 and its key and ciphertext encoding |

Authenticate the exchange, bind the transcript and identities as the
protocol specifies, and derive traffic keys through the protocol's KDF.
Handle entropy failures, retries and secret lifetimes explicitly. Use the
protocol's defined hybrid combiner when both classical and post-quantum
components are required. Differential tests and proof scopes are available by
profile and platform. [Qualification matrix](../../../docs/plan/multi-language-qualification.md) · [Performance and proof evidence](../../../docs/plan/portfolio-verification.md)
