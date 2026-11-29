# SHA-256

[Hash functions](../README.md) · [Implementations](impl/README.md)

SHA-256 is the 256-bit digest in the SHA-2 family. It pads the message with a
64-bit big-endian bit length, expands each 64-byte block to 64 schedule words,
and updates a state of eight 32-bit words. Use it when a protocol specifies a
32-byte SHA-2 digest, such as a signed manifest or a content identifier. NIST
lists 128 bits of collision strength for the full digest. Shared-key
authentication uses HMAC-SHA-256, which provides the proper keyed construction.
[FIPS 180-4 §§ 5–6](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202 Table 4](https://doi.org/10.6028/NIST.FIPS.202) · [HMAC-SHA-256](../../mac/hmac-sha256/README.md)

## API and packages

The Rust crate exposes `digest(message)`, `Sha256::new()`, `update(chunk)`,
and consuming `finalize()`. It returns a 32-byte digest and rejects an update
before changing state if the total message would exceed `2^61 - 1` bytes.
The 11 language entries document their own names, packaging, and streaming
contracts. Algorithm-local SDK material covers native packages and bindings
as well as npm and WASI. [Rust package](impl/rust/Cargo.toml) · [SDK directory](sdk/) · [npm SDK](sdk/npm/README.md) · [WASI SDK](sdk/wasi/README.md)

## Verification

Lean checks the independent FIPS model and the pinned Charon/Aeneas extraction
of the Rust byte API. The source theorems cover the one-shot digest, accepted
streaming, rejected updates, and finalization of arbitrary finite traces. The
known-answer fixtures and native tests cover representative inputs and update
boundaries. [Lean specification](spec/Sha256Spec.lean) · [Source proof and replay](impl/rust/formal/README.md) · [Vector fixtures](spec/vectors.json) · [Rust tests](impl/rust/tests/vectors.rs)

```sh
python -B src/lean/check.py sha256
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha256
```

## Benchmarks and open work

One recorded run measured a 2.992 µs median for a 1 KiB one-shot digest using
the portable Rust build on Windows x64 and an Intel Core i7-12700K. Use the
recorded toolchain and workload to reproduce the comparison. The qualification
roadmap includes additional language and ABI correspondence and target-specific
proof of compiled leakage when this hash processes secret material.
[Recorded SHA-256 measurement](../../../../docs/status/abc-039-benchmark.md) · [Benchmark reproduction](../../../../tools/benchmarks/README.md) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)
