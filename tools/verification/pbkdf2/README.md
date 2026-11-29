# Portable Rust PBKDF2-HMAC-SHA-256 source verification

[Verification tools](../README.md)

The pinned Charon extraction starts at `derive` with the workspace lockfile
and the HMAC dependency's `prepared-key` feature. The symbolic verifier
checks length guard precedence, one-time key setup, prepare/fork/update/finish
data flow, checked 32-bit block indexing, big-endian framing and the caller
buffer's last partial block. It checks both exits of each dynamic loop and
an arbitrary round state with 32 distinct accumulator bytes and preceding
tag bytes. It checks untouched output on length or setup errors and an
untouched suffix after a block error.
The generated Lean model refines the PBKDF2 algorithm for every accepted
request with a provider satisfying `HmacContract`. [RFC 8018 §5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2)

```sh
python -B -m tools.verification.pbkdf2.check --check-mutants
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-pbkdf2-hmac-sha256
```

Two independent Charon extractions must produce identical Lean terms. The
runner audits theorem axioms and records source hashes. It extracts three
real Rust changes in scratch crates. Lean rejects a stricter salt bound.
Symbolic replay rejects a shifted block index and an overwrite in place of
the XOR accumulator. `--model-output` and `--objects` allow the HMAC checker
to reuse the generated source and compiled objects for the concrete provider
link. [Windows replay](source-receipt-windows-x64.json)

The functional replay trusts the pinned Rust-to-LLBC translation, this
symbolic verifier, and its standard-library models for references, slices,
iterators, integer encoding and `Result` control flow. It runs on supported
64-bit hosts. The concrete HMAC and SHA-256 composition is checked by the
[HMAC verification tool](../hmac-hkdf/README.md).
