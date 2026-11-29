# Signature verification differential fuzzing

[Public profile contracts](../../../../src/internal/providers/signature-verification/README.md) · [Verification tools](../../README.md)

The fuzzer drives all 20 public Rust verification SDKs and compares their
decisions with the equivalent C SDKs backed by OpenSSL. The initial corpus
comes from the checked-in positive and negative fixture suite and is extended
with structured rejection cases for every profile.

The rejection cases cover short keys, short or overlong signatures, incorrect
SEC 1 prefixes, RSA moduli with an unset high bit or an even low bit, RSA
signature representatives equal to their modulus, and zero ECDSA signature
scalars. Direct mutations exercise intact and malformed key, message, and
signature combinations. The harness keeps inputs bounded to 4,096 message
bytes and 513 bytes each for keys and signatures. Each generated case calls
the two verification interfaces once.

```sh
node tools/verification/signature-verification/fuzz/run.mjs --native 10
node tools/verification/signature-verification/fuzz/run.mjs --asan 30
node tools/verification/signature-verification/fuzz/run.mjs --native --replay path/to/input
```

The native lane uses stable Rust 1.92. Use the pinned fuzz toolchain for Linux
AddressSanitizer and edge-guided mutation. `--source-coverage` records Rust
provider and harness regions with matching LLVM tools. All modes compile the
C bridge with Clang undefined-behavior traps. Windows needs the OpenSSL
development headers and DLL paths configured in the local ABC environment.
[Windows build setup](../../../build/README.md#windows-local-storage)

`ABC_FUZZ_SEED` selects a reproducible mutation seed, with 197 as this family's
default. `ABC_FUZZ_TARGET_DIR` selects a reusable build cache and
`ABC_FUZZ_CORPUS_DIR` selects a persistent learned corpus.
`ABC_ARTIFACT_DIR` contains the run's report, corpus and failing inputs.
`ABC_LOG_DIR` contains the oracle, build and campaign logs.
