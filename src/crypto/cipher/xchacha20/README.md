# XChaCha20

[Symmetric ciphers](../README.md) · [Language implementations](../../providers/xchacha/README.md)

XChaCha20 is an extended-nonce stream cipher. HChaCha20 takes a 32-byte key and the first 16 bytes of a 24-byte nonce and produces a 32-byte subkey. It applies 20 ChaCha rounds to a state initialized with constants, key, and nonce prefix, then serializes little-endian state words 0–3 and 12–15. ABC supplies the subkey and a 12-byte nonce formed as `00000000 || nonce[16:24]` to the ChaCha20 stream core. The caller chooses the initial 32-bit block counter. Encryption and decryption both XOR the payload with that stream. [XChaCha Internet-Draft §§2.2–2.3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.2) · [RFC 8439 §§2.1–2.4](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.1)

## Integration and limits

Use the raw primitive inside a construction or protocol that explicitly supplies authentication. It provides confidentiality only. Modifying a ciphertext bit flips the corresponding plaintext bit. The large nonce makes independently generated nonces practical when the protocol uses a cryptographically secure random generator and enforces appropriate key lifetimes. Allocate a unique nonce per encryption under a key, and use separate keys for raw stream operations and the companion AEAD. [XChaCha Internet-Draft §§2.1 and 3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.1) · [XChaCha20-Poly1305](../../aead/xchacha20-poly1305/README.md)

| Parameter | ABC contract |
| --- | --- |
| Key and nonce | 32 and 24 bytes respectively |
| Initial block counter | `0..2^32-1`, interpreted in 64-byte blocks |
| Accepted length | At most `2^31-1` bytes, with `ceil(length/64) <= 2^32-counter` |
| Result | One output byte per input byte. Applying the same transform again recovers the input. |

The last counter value can process up to 64 bytes. Ports to another library must agree on the counter range as well as the nonce and plaintext bytes. For example, the raw libsodium API takes a 64-bit initial block counter. [libsodium stream API](https://doc.libsodium.org/advanced/stream_ciphers/xchacha20)

## Evidence and literature

The shared fixture covers 30 raw cases, including published known answers, partial blocks, inverse XOR and counter exhaustion. The qualification report records implementation lineage in 11 languages, platform-specific benchmarks, and the boundary of the Lean construction model. HChaCha20 adds one fixed round computation per message, so the relative overhead depends on the message size and provider. [Shared fixture](../../providers/xchacha/vectors.txt) · [Qualification and benchmarks](../../../../docs/plan/xchacha-qualification.md) · [Registry record](../../../../registry/records/algorithm/xchacha20.json)

The construction is documented in Scott Arciszewski’s archived and expired IRTF Internet-Draft, including a standalone HChaCha20 known answer in §2.2.1 and stream vectors in Appendix A.3.2. Daniel J. Bernstein’s ChaCha paper supplies the original round design. [XChaCha Internet-Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) · [Original ChaCha paper and design resources](https://cr.yp.to/chacha.html)
