# Portable Rust ChaCha20-Poly1305 source verification

[Verification tools](../README.md)

The pinned Charon replay starts at `seal_in_place` and `open_in_place` and
checks their private authentication, padding, length and error-mapping paths.
The symbolic replay checks the payload bound, counter zero for the one-time
Poly1305 key, counter one for payload encryption, and all six ordered
authentication updates. It checks 16 symbolic tag byte pairs and the exact
XOR/OR reduction before selecting the tag-equality branch. On a rejected tag,
the caller's ciphertext remains unchanged. Lean relates the generated model
to the RFC model under its ChaCha20 and Poly1305 provider contracts.
[RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)

```sh
python -B -m tools.verification.chacha20-poly1305.check --check-mutants
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-chacha20-poly1305
```

The runner compares two independently extracted Lean models and audits the
proof's theorem axioms. Requested controls extract four real changes from
scratch Rust crates. Lean rejects a changed payload bound. Symbolic replay
rejects a changed transcript length field, replacement of the OR accumulator
by XOR, and a payload write in the tag-rejection path. `--objects` and
`--model-output` make the checked derivations available to combined proof
replays. [Windows replay](source-receipt-windows-x64.json)

The [composition runner](../chacha20/aead.mjs) also verifies the wrapper with
the actual extracted ChaCha20 and incremental Poly1305 providers. Use the
[specification guide](../../../src/crypto/aead/chacha20-poly1305/spec/README.md)
for the linked statements and the [Linux workflow](../../../.github/workflows/chacha20-model.yml)
for the pinned combined replay.

The functional replay trusts the pinned Rust-to-LLBC translation, this
symbolic verifier, and its standard-library models for references, slicing,
iterators, encoding, `Result` and the functional identity of `black_box`.
The observed tag scan is an LLBC property. Native timing, machine code,
compiler transformations and erasure require separate assurance.
