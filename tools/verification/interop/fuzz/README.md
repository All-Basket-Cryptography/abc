# Interop differential fuzzing

[Interop qualification](../../../../docs/plan/interop-qualification.md) · [Common fuzz runners](../../README.md#differential-fuzzing)

The harness calls all 20 public Rust interop SDKs and compares their results
with the public C SDKs. C uses OpenSSL and the repository's independent C
Keccak permutation. The runner builds the established C conformance bridge
with undefined-behavior checks in trap mode.

Admitted inputs must produce identical digest, HMAC, OTP, or derived-key
bytes. OTP results must contain only ASCII digits. Selected TOTP cases
compare timestamps in the same 30-second window. Selected KDF cases check
that requesting fewer bytes produces the corresponding prefix. Parameter controls
cover short OTP secrets, invalid digit widths, zero and out-of-range
PBKDF2 iterations, and key-derivation outputs at either side of their
limits. Rejections must leave the C output buffer untouched. C inputs
and the output guard remain untouched for every outcome.

## Run and replay

On Windows, load the [ABC environment](../../../build/README.md#windows-local-storage)
in the x64 Visual Studio developer shell. The C bridge uses `clang`,
`llvm-dlltool`, and the OpenSSL SDK in `ABC_OPENSSL_INCLUDE` and
`ABC_OPENSSL_LIBRARY`. Linux uses clang and
`pkg-config --exists libcrypto` with OpenSSL 3 headers. Set `ABC_PYTHON` to
choose the Python executable that builds the bridge.

```sh
node tools/verification/interop/fuzz/run.mjs --native 5
node tools/verification/interop/fuzz/run.mjs --source-coverage 5
node tools/verification/interop/fuzz/run.mjs --asan 15
node tools/verification/interop/fuzz/run.mjs --native --replay path/to/case
```

Use the matching `llvm-profdata` and `llvm-cov` to collect source regions
for the shared Rust provider and harness. Linux ASan uses the pinned
cargo-fuzz toolchain and edge guidance for the Rust target. The
installed OpenSSL library remains outside both sanitizer builds.

## Corpus and bounds

The initial corpus derives from the [interop vectors](../../../../src/internal/providers/interop/vectors.txt)
and synthetic boundary cases. The input begins with profile and mutation
selectors, little-endian 16-bit lengths for key, message and output,
and a little-endian 64-bit moving factor or PBKDF2 iteration field.
The body holds the key, message or salt, and HKDF info. Short headers fill
missing bytes with zeros. Key length is capped at 256 bytes, and message
and info at 2,048 bytes each.

Admission tests exercise the full `u64` OTP factor and exact HKDF
maximum. Ordinary HKDF output is capped at 256 bytes. PBKDF2 executions
use at most 64 iterations and 128 output bytes. Dedicated rejection
cases use iteration counts above `INT_MAX`.

`result.json` records the platform, mode, seed, oracle version, sanitizer,
and engine statistics. Use `ABC_FUZZ_TARGET_DIR` to reuse binaries and
`ABC_FUZZ_CORPUS_DIR` to retain learned inputs separately from the
boot corpus. [LibFuzzer options](https://llvm.org/docs/LibFuzzer.html#options)
