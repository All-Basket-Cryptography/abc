# BLAKE2b

[Hash functions](../README.md) · [Specification](spec/README.md) · [Implementations](impl/README.md)

BLAKE2b uses 64-bit words and 12 compression rounds per 128-byte block. The
ABC profile is the sequential, unkeyed function with a digest of 1–64 bytes.
It fits protocols that specify BLAKE2b and an exact output width. The output
width is a parameter of the hash, so both endpoints must agree on it before
processing input. Shorter digests decrease the collision margin. The 11
language entries document their local API and package details.
[RFC 7693 §§ 2–3](https://www.rfc-editor.org/rfc/rfc7693.html#section-2) · [Original BLAKE2 design](https://eprint.iacr.org/2013/322)

## API

The `no_std` Rust implementation supports unkeyed sequential hashing with
digest sizes from 1 to 64 bytes. `Blake2b::new` binds the output length into the
parameter word before any input is processed. The streaming context keeps its
last block pending, even when it is exactly 128 bytes. Feed chunks with
`update`. `finalize(&self, output)` writes a snapshot digest into an output
slice of the configured size. `digest(input, output)` uses its output slice
length as the requested size. The API checks the 128-bit byte
counter before mutating state and checks output capacity before writing bytes.
[Rust package](impl/rust/Cargo.toml)

## Verification

The test suite includes the RFC's `abc` example, different output-size domain
parameters, zero and full final blocks, every two-chunk split near 128 and 256
bytes, a synthetic counter overflow, and unchanged outputs on length errors.
The differential command checks both Rust entry paths with all 64 digest sizes
at nine message lengths using Python's `hashlib.blake2b` as an independent oracle.
[Rust tests](impl/rust/tests/vectors.rs) · [Differential verifier](verify.py) · [RFC 7693 Appendix A](https://www.rfc-editor.org/rfc/rfc7693.html#appendix-A)

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-blake2b
python -B src/crypto/hash/blake2b/verify.py
```

Lean 4.31.0 checked the [buffer arithmetic](spec/Blake2bBuffer.lean) for a
retained final block. The lemmas cover lengths up to one block and exact block
multiples, with the final full block included in the pending bytes.

The roadmap covers source-level refinement of the parameter block, counter,
final-block flag, compression, and streaming output. Keyed and tree profiles,
native acceleration, SDK release, and production qualification are additional
work. The portfolio benchmark provides a public comparison for the maintained
one-shot profile. Argon2id uses its own RFC-defined BLAKE2b-based expansion.
[Benchmark reproduction](../../../../tools/benchmarks/README.md#profile-portfolio-benchmark) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md) · [Argon2id](../../kdf/argon2id/README.md)
