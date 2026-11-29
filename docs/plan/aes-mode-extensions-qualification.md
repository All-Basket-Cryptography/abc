# AES feedback, ciphertext stealing and GMAC qualification

[Qualification index](README.md) · [Provider and SDK setup](../../src/internal/providers/aes-mode-extensions/README.md) · [Benchmarks](#benchmarks)

This portfolio adds 21 parameter profiles in C, C++, C#, Go, Java,
JavaScript, Kotlin, Python, Rust, Swift and TypeScript. Each family uses
AES-128, AES-192 and AES-256 and declares its exact input and output
contract. The AES block width is 16 bytes for every key size.
[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

| Construction | Contract and application | Primary specification |
| --- | --- | --- |
| CFB8 | Eight-bit feedback. Accepts any byte length. Each byte updates the feedback register, making the next AES call dependent on that byte. Use with protocols that specify byte feedback and provide authentication. | [NIST SP 800-38A §6.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) |
| CFB128 | Full-block feedback. Requires multiples of 16 bytes. Encryption advances with each ciphertext block, including during decryption. | [NIST SP 800-38A §6.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) |
| OFB | Full-block output feedback with a truncated final mask. The same transform applies in both directions. An IV must be unique under its key. | [NIST SP 800-38A §6.4](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) |
| CBC-CS1, CS2 and CS3 | Length-preserving encryption of at least 16 bytes. The variants serialize the last two pieces in different orders. Use the variant named by the enclosing protocol. | [NIST SP 800-38A CBC-CS addendum](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final) |
| GMAC | GCM authentication with empty plaintext and the application bytes as associated data. This portfolio fixes a 12-byte nonce and a full 16-byte tag. Use for authenticated records whose confidentiality is handled by the enclosing protocol when needed. | [NIST SP 800-38D §§5.2.1, 7.1–7.2 and 8](https://csrc.nist.gov/pubs/sp/800/38/d/final) |

CBC-CS and both CFB modes require a fresh unpredictable IV. OFB requires
a unique IV per key. These confidentiality modes require an enclosing
construction to supply authentication. GMAC requires a nonce unique
under its key across all uses of GCM and GMAC. Record replay and key
allocation belong to the protocol.
[NIST SP 800-38A Appendix C](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) · [NIST SP 800-38D §8](https://csrc.nist.gov/pubs/sp/800/38/d/final)

All three ABC CTS profiles apply CBC with the supplied IV for exactly
one block, following OpenSSL's convention. For two or more aligned
blocks, CS1 and CS2 match CBC and CS3 swaps the last two ciphertext
blocks. With a partial tail, CS1 puts the short piece first and CS2
and CS3 put the full block first. The six RFC 3962 vectors apply to the
multi-block transform. The RFC's one-block case uses ECB.
[OpenSSL CTS parameters](https://docs.openssl.org/3.5/man3/EVP_EncryptInit/#parameters) · [RFC 3962 §5 and Appendix B](https://www.rfc-editor.org/rfc/rfc3962.html#section-5)

## Conformance and proof

The corpus has 444 rows, including 111 published cases and 90 explicit
input rejections. Ninety published CFB and OFB cases come from the NIST
AES multiblock vectors, fifteen GMAC cases use CAVP GCM records with
empty plaintext, and six AES-128 CS3 cases come from RFC 3962 Appendix B.
The generator verifies the published outputs and uses PyCA/OpenSSL for
deterministic inputs, including one-block CTS with a nonzero IV, aligned
and partial tails, empty data, and invalid key, IV or input lengths.
Each library replays its public SDK in both directions and checks altered
and malformed GMAC tags.
[AES MMT vectors](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/block-ciphers#test-vectors) · [GCM test vectors](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes#test-vectors) · [Corpus](../../src/internal/providers/aes-mode-extensions/vectors.txt) · [Generator](../../tools/compatibility/portfolio/aes_mode_extensions_vectors.py)

The Lean models state the feedback round trips, tail reconstruction and
layout properties, and GMAC composition with GCM. These results are scoped
to the model definitions and assumptions in the proof index. Remaining
assurance work includes equivalence to each external provider and its
compiled implementation, leakage analysis, and provider-specific limits.
[Proof index](../../src/internal/providers/aes-mode-extensions/spec/README.md) · [Assurance policy](../security/trust-and-source-policy.md)

## Benchmarks

Run the public-interface benchmark after conformance.

```sh
python -B -m tools.compatibility.portfolio.aes_mode_extensions --output .abc/artifacts/aes-mode-extensions --bench
```

Each language reports 126 workload rows. The profiles measure seal and
open, or authenticate and verify, at three message lengths. CFB, OFB and
GMAC use 16, 256 and 4,096 bytes. CTS uses 17, 257 and 4,097 bytes to
measure the partial-tail path. Corpus replay also exercises aligned CTS.
Timing includes provider setup, input handling and output construction.
CI saves repetitions, elapsed nanoseconds, platform and tool versions.
These short measurements characterize the given revision and workload.
Repeat on the same host and control for provider, CPU and run configuration
when comparing timing. Benchmark inputs are public and reuse test parameters.
[CI workflow](../../.github/workflows/aes-mode-extensions.yml) · [Benchmark guide](../../tools/benchmarks/README.md)
