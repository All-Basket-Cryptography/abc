# AES mode differential fuzzing

[AES construction qualification](../../../../docs/plan/aes-modes-qualification.md) · [Common fuzz runners](../../README.md#differential-fuzzing)

The harness exercises all 20 public Rust AES mode SDKs. The independent
oracle calls the public C SDKs backed by OpenSSL through the same bridge
used by the native conformance suite. It compares exact ciphertext, tags,
wrapped keys and recovered data. It checks that malformed packets are
rejected consistently and that C failure leaves the supplied output and
length untouched.

The workload includes published and supplemental [vector seeds](../../../../src/internal/providers/aes-modes/vectors.txt)
for every profile. Additional edges include raw packet opening, short keys,
the last CTR counter and a counter overflow, duplicate XTS key halves, and
tampered SIV associated data or SIV/KW/KWP packets. CBC, CTR and XTS are
checked for functional agreement and inversion within their admitted inputs.

## Run and replay

On Windows, load the [ABC environment](../../../build/README.md#windows-local-storage),
use the native Rust toolchain, and ensure `clang`, `llvm-dlltool` and
Python are on PATH. Set `ABC_OPENSSL_INCLUDE` and `ABC_OPENSSL_LIBRARY`
to the SDK headers and the 64-bit `libcrypto-3-x64.dll`. The OpenSSL
requirements match the C conformance bridge. Linux uses `clang` and
`pkg-config --exists libcrypto` with OpenSSL 3 development headers.
`ABC_PYTHON` optionally selects the Python executable.

```sh
node tools/verification/aes-modes/fuzz/run.mjs --native 5
node tools/verification/aes-modes/fuzz/run.mjs --source-coverage 5
node tools/verification/aes-modes/fuzz/run.mjs --asan 15
node tools/verification/aes-modes/fuzz/run.mjs --native --replay path/to/crash-file
```

The source coverage mode requires matching `llvm-profdata` and `llvm-cov`
tools. It reports the common Rust implementation and the harness files.
ASan uses the pinned Linux cargo-fuzz toolchain and guides mutations with
instrumented Rust edge counters. OpenSSL and the C oracle are external to
that sanitizer instrumentation. Replay rebuilds the oracle and the requested
harness mode, then executes just the supplied input.

The byte format is a profile selector modulo 20, an operation and mutation
selector, a context length, a two-byte little-endian mutation position, a
64-byte key slot, and the context and payload. Short inputs are zero-filled
in the prefix. The context and payload are bounded at 64 and 1,024 bytes.

The selected platform, mode, oracle version, seed, input count and wall time
are recorded in `result.json`. Logs and failing inputs follow the configured
ABC paths. Use `ABC_FUZZ_TARGET_DIR` to reuse binaries and
`ABC_FUZZ_CORPUS_DIR` to retain learned corpus files independently of the
seed material. Compare throughput only across equal inputs, hardware,
toolchain and instrumentation. [LibFuzzer run options](https://llvm.org/docs/LibFuzzer.html#options)
