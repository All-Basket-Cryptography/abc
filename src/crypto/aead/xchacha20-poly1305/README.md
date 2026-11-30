# XChaCha20-Poly1305

[Authenticated encryption](../README.md) · [Language implementations](impl/README.md)

XChaCha20-Poly1305 derives a subkey with HChaCha20 using a 32-byte key and the first 16 bytes of a 24-byte nonce. It uses the subkey and `00000000 || nonce[16:24]` with the ChaCha20-Poly1305 construction in RFC 8439. ChaCha20 block 0 supplies the Poly1305 one-time key and payload encryption starts at block 1. The authenticator binds the exact associated data (AAD) and ciphertext. AAD remains visible. [XChaCha Internet-Draft §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2) · [RFC 8439 §2.6](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.6) · [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)

## Integration and limits

Use this profile when both ends of an application record format select its 24-byte nonce and full authentication tag. The long nonce reduces random collisions for systems that generate nonces independently. Use a cryptographically secure random generator when the protocol chooses random nonces, keep nonces unique per key, and enforce the protocol’s key lifetime. A repeated nonce under the same key repeats the derived stream and Poly1305 one-time key. Use separate keys when a system also implements the raw XChaCha20 stream. [XChaCha Internet-Draft §§2.1 and 3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.1) · [libsodium combined-mode API](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

| Parameter | ABC contract |
| --- | --- |
| Key and nonce | 32 and 24 bytes respectively |
| Plaintext and AAD | At most `2^31-1-16` bytes of plaintext and `2^31-1` bytes of AAD per call |
| Packet | Ciphertext followed by the 16-byte tag, up to `2^31-1` bytes in total |
| Open | Returns plaintext only after successful authentication. Use the same nonce and exact AAD bytes as seal. |

The Rust SDK also supports detached encryption with `seal_in_place`.
It replaces a caller-owned plaintext buffer with ciphertext and returns the
16-byte tag separately, avoiding a new packet allocation. The algorithm's
nonce and size requirements apply to both interfaces.

Nonce storage, protocol identification, framing, replay protection, and key rotation are supplied by the containing protocol. For interoperation, confirm the peer’s algorithm identifier, AAD serialization, and tag placement. The longer transmitted nonce and the fixed subkey derivation add per-record costs, which are most visible with small payloads. Compare the report’s measured platform and provider with the target application. [Qualification and benchmarks](../../../../docs/plan/xchacha-qualification.md)

## Evidence and literature

Scott Arciszewski’s archived and expired IRTF Internet-Draft defines the extended-nonce construction and publishes a known answer in Appendix A.3.1. ABC replays 88 AEAD cases, including that known answer, empty plaintext, truncated packets, and changes to the tag, AAD, nonce and ciphertext. The qualification report records implementation lineage in 11 languages and the scope of the Lean construction model. [XChaCha Internet-Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) · [Shared fixture](../../../internal/providers/xchacha/vectors.txt) · [Qualification report](../../../../docs/plan/xchacha-qualification.md) · [Registry record](../../../../registry/records/construction/xchacha20-poly1305.json)
