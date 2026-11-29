# AES-mode qualification

[Qualification index](README.md) · [Exact profile and SDK contracts](../../src/internal/providers/aes-modes/README.md) · [Benchmarks](#benchmarks)

This portfolio contains 20 profiles across seven constructions. CBC, CTR,
CMAC, SIV, KW, and KWP use AES-128, AES-192 or AES-256. XTS uses two AES-128
keys or two AES-256 keys. Each profile exposes an entry point in C, C++, C#,
Go, Java, JavaScript, Kotlin, Python, Rust, Swift and TypeScript.
[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Construction and use

| Construction | Contract and use | Primary specification |
| --- | --- | --- |
| CBC | Full blocks with an unpredictable IV, no implicit padding. Provides confidentiality for existing authenticated formats. | [NIST SP 800-38A §6.2](https://csrc.nist.gov/pubs/sp/800/38/a/final) |
| CTR | Full-width big-endian counter, positive counts checked before the counter could wrap. An external mechanism authenticates the data. | [NIST SP 800-38A §6.5 and Appendix B](https://csrc.nist.gov/pubs/sp/800/38/a/final) |
| CMAC | 16-byte tag, with separate subkeys for complete and incomplete final blocks. Include all protocol fields in the authenticated message. | [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final) |
| SIV | Deterministic authenticated encryption with exactly one potentially empty associated-data component. Encodes synthetic IV before ciphertext. | [RFC 5297 §§2.4–2.7](https://www.rfc-editor.org/rfc/rfc5297.html#section-2.4) |
| KW | Integrity register with eight `0xa6` bytes. Wraps key material with length at least 16 bytes and divisible by eight. | [NIST SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) · [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html) |
| KWP | Integrity register binds key length. Handles short and non-aligned keys, with recovery checking the prefix, length and zero padding. | [NIST SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) · [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649.html) |
| XTS | Distinct data and tweak keys, storage tweak, data units up to 2²⁰ blocks, and ciphertext stealing for partial blocks. Provides storage confidentiality. | [NIST SP 800-38E](https://csrc.nist.gov/pubs/sp/800/38/e/final) · [IEEE 1619](https://standards.ieee.org/ieee/1619/7152/) |

Use an authenticated format for network or file content that may be modified
by an attacker. CBC and CTR require separate authentication and correct IV or
counter allocation. XTS uses a storage-specific tweak and handles changes to
individual data units independently. Key-wrap profiles belong at a key
transport boundary. Secret generation, key separation, replay prevention,
and format-specific error handling belong to the calling protocol.

## Verification

The shared fixture records 206 vectors with the profile ID, key, context,
plaintext, and exact output. The portable replay invokes all public SDKs, checks
sealing and opening, and exercises malformed inputs. A vector can establish
byte compatibility with a published result. Cross-provider cases cover corner
conditions such as empty CMAC/SIV, partial XTS blocks and non-aligned padded
key lengths. Each case uses synthetic public inputs.
[Vectors](../../src/internal/providers/aes-modes/vectors.txt) · [Generator and provenance](../../tools/compatibility/portfolio/aes_modes_vectors.py) · [Public SDK replay](../../tools/compatibility/portfolio/aes_modes.py)

```sh
python -B -m tools.compatibility.portfolio.aes_modes --languages c cpp csharp go java javascript kotlin python rust swift typescript --output .abc/aes-modes-replay
```

### Lean

The storage model proves CBC inversion and length for arbitrary full-block
sequences under the block cipher inverse assumption. It proves CTR's
full-width counter encoding is injective over the admitted range, its
byte-length guard agrees with the last counter condition, and reapplying its
keystream recovers both full blocks and a partial tail. The XTS theorems
cover XEX inversion, repeated full blocks, and the ciphertext-stealing
splice and its length. Separate models check CMAC/SIV framing and key-wrap
properties. The replay checks 36 audited declarations, treats incomplete proofs as errors, and the
exported theorems report their transitive axioms.
[Model and theorem index](../../src/internal/providers/aes-modes/spec/README.md)

```sh
python -B src/internal/providers/aes-modes/spec/check.py
```

The proofs establish stated construction properties for the Lean definitions
and their AES primitive assumptions. Runtime tests establish sampled agreement
for the named language entries and providers. Source equivalence across runtimes,
implementation-level leakage analysis, and production approval are tracked separately.
[Trust and source policy](../security/trust-and-source-policy.md)

## Benchmarks

The runner measures warmed one-shot seal or authenticate calls over 16,
256, and 4,096 input bytes. CBC, CTR, and XTS use a zero-filled context
of 16 bytes. SIV uses ASCII `ABC benchmark context`. Key wrap uses an empty
context. Timing includes output allocation and copying where applicable.
Inputs and setup are outside the timed loop. Each language emits 60 rows
with the profile, payload bytes, repetition count and elapsed nanoseconds.

```sh
python -B -m tools.compatibility.portfolio.aes_modes --languages c cpp csharp go java javascript kotlin python rust swift typescript --bench --output .abc/aes-modes-benchmark
```

Platform cryptography can use hardware AES. CBC encryption, CMAC, and key wrap
have sequential dependencies. CTR counter blocks are independent. SIV traverses
the payload for authentication and encryption. Timing reflects the runtime and
provider for this API on the specific machine. Separate measurements are
needed to assess leakage, key erasure and application-level throughput.
[Benchmark guidance](../../tools/benchmarks/README.md#timing-and-leakage-evidence)

## Future work

Extend source refinement beyond the mode models. Measure provider behavior
and hardware acceleration on target platforms. Add end-to-end conformance
tests for applications that select these raw wire contracts.
