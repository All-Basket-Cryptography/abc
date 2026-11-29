# Formal and repository verification

[Tools](../README.md) · [Research replay](../../docs/guides/reproducibility.md) · [Trust policy](../../docs/security/trust-and-source-policy.md)

Choose a replay by the evidence you need. A model theorem establishes a property of the specification. Source refinement checks a named implementation against a model under the stated assumptions. Runtime tests and artifact checks exercise the listed provider, platform and build.

| Replay | What is checked |
| --- | --- |
| [Toolchain probe](probe/README.md) | Isolated arithmetic example for pinned extraction, Lean and native fuzz tooling. |
| [SHA-256 core](../../src/crypto/hash/sha256/impl/rust/formal/README.md) · [HMAC and HKDF](hmac-hkdf/README.md) | Source-derived contracts and composed Rust results at the recorded entry points. |
| [SHA-512](sha512/README.md) · [Keccak/SHA3/SHAKE](keccak/README.md) | Byte-level compression, sponge, streaming and wrapper proofs as described per module. |
| [AES-256](aes256/README.md) · [AES-256-GCM](aes256-gcm/README.md) | Portable block and key schedule, GHASH, CTR and source composition. |
| [AES modes](../../src/internal/providers/aes-modes/spec/README.md) | Construction proofs for CBC, CTR, CMAC, SIV, KW, KWP and XTS and the concrete FIPS block model for every standard AES key width. |
| [ChaCha20](chacha20/README.md) · [Poly1305](poly1305/README.md) · [ChaCha20-Poly1305](chacha20-poly1305/README.md) | Extracted primitives and the end-to-end in-place source composition. |
| [XChaCha profiles](../../src/internal/providers/xchacha/rust/spec/README.md) | Reference-model proofs for subkey derivation, stream bounds and authenticated decryption. |
| [PBKDF2](pbkdf2/README.md) · [scrypt](scrypt/README.md) | Source extraction, bounded arithmetic, and concrete KDF composition. |
| [RSA and ECDSA verification](../../src/internal/providers/signature-verification/spec/README.md) | Public representative and padding properties, curve inputs, and executable reference replay. |
| [Shared Lean models](../../src/lean/README.md) | Model-only checks and encodings used across algorithms. |

From the repository root, use each guide's pinned tools and target platform. Keep the source and model digests, checked statements, preconditions, standard-library models, axiom audit, and negative controls with the proof receipt. [CI and reviewed evidence](../../docs/architecture/ci.md) · [Portfolio evidence](../../docs/plan/portfolio-verification.md)

## Differential fuzzing

On Windows, load the [ABC environment](../build/README.md#windows-local-storage) and use the x64 Visual Studio developer shell with Rust 1.92.0. The native mode runs the differential target without edge instrumentation. Add `--coverage` to collect LLVM source regions with the matching `llvm-profdata` and `llvm-cov`. On Linux, `--asan` uses `nightly-2026-03-30` and `cargo-fuzz` 0.13.2 with edge guidance and AddressSanitizer. [Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz.html)

```sh
node src/crypto/hash/sha256/impl/rust/fuzz/run.mjs --native 5
python -B -m tools.abc_cli fuzz --implementation aead-abc-rust-portable --coverage --budget 5s
python -B -m tools.abc_cli fuzz --implementation aes-modes-abc-rust-portable --asan --budget 15s
python -B -m tools.abc_cli fuzz --implementation interop-abc-rust-portable --coverage --budget 5s
node tools/verification/fuzz-suite.mjs --mode native --seconds 5 signature-verification
node tools/verification/fuzz-suite.mjs --mode asan --seconds 15 --jobs 2
```

The suite can run SHA-256, AEAD, AES modes, interoperability and signature
verification campaigns in parallel. Pass family names to select a subset.
Set `--jobs 1` for serial timing. The combined result records each target's
exit status, spent fuzz time, setup and replay overhead, cases per second
and engine edge counters when available. Compare measurements with the
same toolchain, sanitizer mode, concurrency, seed and corpus.

Use the same seed, corpus and build for a replay. The Windows ABC
environment sets `ABC_FUZZ_TARGET_DIR` to reuse compilation by family and
instrumentation mode. Set that directory explicitly on other hosts.
With `ABC_FUZZ_CORPUS_DIR` set, libFuzzer writes discoveries to a
separate directory for each family and also reads the per-run seeds. The
scheduled workflow keeps successful discoveries between runs. Hosted
Linux uses one job per family with an independent budget and artifacts.
Reports and failing inputs go under `ABC_ARTIFACT_DIR` and logs under
`ABC_LOG_DIR`, with `.abc` as the default. Fuzz execution times exclude
compilation and oracle setup. To replay a saved case, use the
target's documented replay command and matching build mode.
[AEAD oracle](aead/fuzz/README.md) · [AES mode oracle and replay](aes-modes/fuzz/README.md) · [Interoperability oracle and replay](interop/fuzz/README.md) · [RSA and ECDSA oracle and replay](signature-verification/fuzz/README.md) · [libFuzzer corpus handling](https://llvm.org/docs/LibFuzzer.html#corpus)

One paired Windows x64 native run used two workers and a two-second
budget per family for SHA-256, AEAD, AES modes and interoperability.
Wall time was 62.9 seconds with an empty build cache and 8.0 seconds
with the same compiled targets reused. This measures verification
workflow latency on one machine.
