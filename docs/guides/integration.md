# Integration and interoperability

[Guides](README.md) · [Language index](languages.md)

ABC is useful for comparing library choices, validating interoperability, and reproducing evidence on a candidate platform. Use established protocol and format specifications to choose the combination of primitives, parameter suite, and message encoding. [Algorithm directory](../../src/crypto/README.md)

| Need | Starting point | Integration questions |
| --- | --- | --- |
| Protect application data in transit or at rest | [Authenticated encryption](../../src/crypto/aead/README.md) | How does the format encode a nonce, ciphertext, tag and associated data? Who enforces nonce uniqueness per key, key-usage limits and rotation? Can callers access plaintext only after verification succeeds? |
| Generate a digest, keyed authenticator or XOF | [Hashes](../../src/crypto/hash/README.md) · [MACs](../../src/crypto/mac/README.md) | Does the protocol require authentication or a public digest? Are output length, tag length, domain separation, and MAC key-usage limits explicit? |
| Derive keys or process a low-entropy password | [Key derivation](../../src/crypto/kdf/README.md) | Does the input have sufficient entropy for HKDF? How does the protocol encode the derivation context? For password inputs, where are the salt, format version, latency and memory costs recorded and bounded? |
| Establish a shared secret | [Key agreement and encapsulation](../../src/crypto/agreement/README.md) | How are peers, public keys and transcripts authenticated? Which protocol specifies the KDF, key encoding, and any hybrid or migration rules? |
| Authenticate signed data | [Signatures](../../src/crypto/signature/README.md) | What canonical encoding, signature format and public key validation does the protocol require? Is the exact curve or post-quantum parameter set specified? |

## Evaluate a specific integration

1. Choose the algorithm and exact interoperable profile before choosing a provider. Use the [qualification index](../plan/README.md) to distinguish portable cores, runtime providers, and bindings.
2. Choose a target and resolve every dispatched path, including fallback, with a real package or native build. Record runtime versions, feature flags, architecture and the provider identity the application observes.
3. Reproduce known answers and cross-provider interoperability from the actual wire bytes. Exercise documented invalid inputs and failure paths, including output-buffer ownership and error behavior. Use the installable artifact when evaluating a packaged consumer.
4. Apply operational policy for key generation, storage, rotation, zeroization, nonce assignment, and resource limits. Consider target-specific side-channel evidence and dependency maintenance in the same review.
5. Confirm matching outputs before timing. Measure representative payloads and production build options. Track latency, throughput and resource costs with the [benchmark method](../../tools/benchmarks/README.md). Record the exact measured and packaged provider.
6. Review release evidence and maintenance commitments before deployment. The current portfolio participates in the research qualification path. See the [acceptance record](../status/acceptance.md) and [trust policy](../security/trust-and-source-policy.md).

## Modular SDKs

The [language index](languages.md) links algorithm-specific `impl/` directories and shared provider implementations. The separate [SHA-256 SDK directory](../../src/crypto/hash/sha256/sdk/README.md) contains package and binding research for that algorithm. Each entry documents the platform and package workflow available for it. [Release and clean-consumer tools](../../tools/release/README.md)

For byte and signature formats, see the [cryptographic utilities](../../src/support/README.md).
Select an explicit encoding variant, supply the trusted issuer key for a
certificate signature, and authenticate an envelope's exact header bytes
using the protocol's selected AEAD.
