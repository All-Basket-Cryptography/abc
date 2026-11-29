# HKDF-SHA-256

[Implementations](../README.md) · [Algorithm guide / 演算法指南](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#rust)

Research key derivation over the ABC HMAC-SHA-256 implementation. Call `derive`
for extract and expand in one step, or use `extract` and `Prk::expand` for
separate operations. The free `expand` accepts an existing pseudorandom key
of at least 32 bytes. Callers own the output buffer and choose its length.
Lean checks the extracted Rust extract, expand, and derive operations against
the RFC specification, including unchanged output on error. Secret-memory
handling, target-specific timing behavior, and production review remain open.

Run `cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked -p abc-hkdf-sha256` from the repository root.
The vectors use [RFC 5869 appendix A.1–A.3](https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A).
