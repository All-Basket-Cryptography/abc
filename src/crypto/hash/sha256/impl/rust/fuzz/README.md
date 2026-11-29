# SHA-256 differential fuzzing

[Rust implementation](../README.md) · [SHA-256 specification](../../../spec/README.md)

```sh
python -m tools.abc_cli fuzz --implementation sha256-abc-rust-portable --budget 5s
```

The harness feeds messages and in-band chunk instructions to ABC's portable Rust API. It compares one-shot, intermediate clone/finalize, and final streaming digests against RustCrypto `sha2` v0.10.9. The seed corpus covers padding and block boundaries through 4,096 bytes. A second run flips one bit in the digest presented to the oracle and must fail the differential check. [RustCrypto API and source](https://docs.rs/sha2/0.10.9/sha2/)

The runner preserves seed inputs, sets per-input timeout and RSS limits, and records the engine logs, corpus digests, and fault output under `.abc/sha256-fuzz/`. The summary includes the run count and elapsed time when available in the engine report.

The Windows CLI uses native libFuzzer. With `--coverage`, the Windows runner also builds with LLVM source instrumentation and exports covered region, line, and function counts. This option requires `llvm-profdata` and `llvm-cov` compatible with the Rust compiler's LLVM version. The non-Windows CLI requests edge counters using the pinned nightly and `cargo-fuzz`. The native and edge modes use the same oracle and corpus. [Rust source-based coverage](https://doc.rust-lang.org/rustc/instrument-coverage.html)
