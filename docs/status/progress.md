# ABC project progress

The [current task status](tasks.json) is overlaid on the archived [40-task backlog](../plan/abc/TASKS.json). Run `python -m tools.abc_cli status` for the combined board or `python -m tools.abc_cli docs build` for the static explorer. The [repository audit](repository-audit.md) and [PR #1 qualification](pr-1-qualification.md) record the starting point and first hosted checks.

## Main and candidate evidence

- Main revision `e665b88` added AES-192-GCM and AES-128/192/256-CCM. The baseline and Lean checks passed. Windows bounded-add fuzz passed 10,000 inputs, and the SHA-256 differential fuzz passed 1,076,077 inputs after a Windows toolchain startup retry. [PR #6](https://github.com/All-Basket-Cryptography/abc/pull/6) · [Main assurance](https://github.com/All-Basket-Cryptography/abc/actions/runs/46245336464)
- Candidate `71a3af2` verified XChaCha20 and XChaCha20-Poly1305 against 118 shared cases in each of 11 languages. Its Lean reference-model run passed 21 theorems and three negative controls. [Qualification and benchmark report](../plan/xchacha-qualification.md) · [Swift run](https://github.com/All-Basket-Cryptography/abc/actions/runs/46248011374)

- Main revision `627b4f8` includes the source-derived PBKDF2 and scrypt
  compositions. The main native and Lean workflow passed, including 10,000
  bounded-add and 678,237 SHA-256 differential inputs in the two Windows
  jobs. [Merge](https://github.com/All-Basket-Cryptography/abc/pull/4) · [CI](https://github.com/All-Basket-Cryptography/abc/actions/runs/46184830658)
- Candidate source revision `a76a2bc` adds end-to-end x86-64 Rust AES-256-GCM
  and ChaCha20-Poly1305 refinements against extracted providers. The two
  Linux proof replays passed. The separate runtime replay passed 200 Windows
  cells and the 20 Swift profiles on macOS arm64. [AES-GCM and other Lean replays](https://github.com/All-Basket-Cryptography/abc/actions/runs/46187431134) · [ChaCha20-Poly1305 proof and composition](https://github.com/All-Basket-Cryptography/abc/actions/runs/46187434395)

- The project documentation now connects the 20-profile portfolio and the
  auxiliary Keccak permutation to its language leaves, source evidence,
  SDKs and measurements. The first-party licensing decision is recorded as
  Apache-2.0. [Documentation](../README.md) · [Licensing](../governance/licensing.md)

## Local checks

- The 20-profile qualification matrix records the native and provider-backed SDKs across 11 languages, their independent conformance evidence, and which theorem statements have run in Lean. [Qualification matrix](../plan/multi-language-qualification.md) · [Recent evidence and benchmarks](../plan/remaining-profiles-evidence.md)

- The relocated workspace passed 14 Rust tests, including NIST SHA-256 and SHA3-256 vectors, SHA-256 streaming and length boundaries, RFC HMAC and HKDF vectors, and the WASI streaming adapter. Run `cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --workspace --locked --offline`.
- Five registry fixture groups, sixteen Git and planner tests, and four runner tests passed. The local suites verify real Git revision planning, timeout and dependency handling, receipt authentication, cache reuse, and the final gate. The baseline CI CLI passed in a committed scratch repo and rejected a missing worker receipt. [Graph evidence](graph.md)
- The arithmetic probe executed 10,000 native fuzz inputs and rejected a faulty implementation. The extracted SHA-256 revision passed 102,672 differential inputs against RustCrypto with coverage of 227 of 237 LLVM source regions and rejected a deliberately wrong digest. The Windows run used no sanitizer or edge counters. [Formal and fuzz evidence](formal-and-fuzz.md)
- A pinned original-language HACL* compatibility probe used the CPython native `_sha2` backend and an independent OpenSSL comparison. A synthetic upstream drill identified affected and unresolved releases and ran the installed Python compatibility checks. [Original-language probe](abc-036-upstream-route.md) · [Upstream drill](upstream-maintenance-drill.md)
- The local public-input benchmark measured 1 MiB SHA-256 throughput at a median of 334.85 MiB/s. [Benchmark result and environment](abc-039-benchmark.md)

## Packaged research SDKs

`python -m tools.abc_cli conformance --output dist/conformance-v0-1` builds and tests research packages in separate consumer projects. Supply `--browser` with the Chrome executable to qualify the browser target. The Windows Java build uses `ABC_JAVA_HOME` pointing at JDK 17. On this host, invoke the installed Python executable directly because the Windows Store alias is unavailable.

| SDK | Local package and test scope |
| --- | --- |
| Rust | Source crate extraction and clean Cargo consumer, Rust 1.92.0 |
| C | Windows x64 ZIP, static and shared CMake consumers, eight-symbol ABI baseline |
| C++ | Windows x64 ZIP, C++17 CMake consumer using the C ABI |
| Go | Windows amd64 Go 1.24.9 module and DLL, clean offline consumer with `CGO_ENABLED=0` |
| Java | Windows amd64 JNI JAR and POM, Java 17.0.12 consumer with `-Xcheck:jni`. The JVM reported local-reference warnings from its `NetworkInterface.getAll` entropy enumeration. The consumer passed. |
| npm | Installed tarball with WASM and TypeScript declarations, Node 24.12 and Chrome 158 external consumers |
| Python | Windows x64 CPython 3.13 PyO3 wheel and source distribution, separate offline virtual environments |

[Native SDK evidence](native-sdks.md) and the [Node backend decision](../architecture/decisions/node-backend.md) record additional checks. The seven SDKs share the Rust SHA-256 core. This package set establishes the compatibility baseline.

## Remaining acceptance

- M0 has a passing pinned Rust-to-Lean bounded probe. M1 candidate fixtures and the same-revision planner, worker and receipt rehearsal passed on GitHub. The hosted required gate awaits an independently reviewed Git baseline. [CI baseline procedure](../architecture/ci.md#first-baseline)
- M2 has checked Rust SHA-256, HMAC-SHA-256, HKDF-SHA-256 and SHA3-256 implementation refinements and browser WASM coverage. Independent review remains open. [Formal evidence](formal-and-fuzz.md) · [Portfolio proof scopes](../plan/portfolio-verification.md)
- M3 through M5 have local research packages, a Rust/npm research replay path, and initial governance and upstream tooling. Production approval, broader platform evidence, previous-version compatibility, and backlog expansion remain open. The [acceptance review](acceptance.md) records each check.

The Rust and npm research set passed exact-byte replay from clean build directories. Use `python -m tools.abc_cli release prepare --profile research --output dist/research` and `python -m tools.abc_cli release verify --manifest dist/research/release-set.json` to repeat the check. The manifest records the source snapshot and local consumer results. Production eligibility requires a reviewed source revision, independent review, and checked assurance evidence.
