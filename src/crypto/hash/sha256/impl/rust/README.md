# ABC SHA-256

[Implementations](../README.md) · [Algorithm guide / 演算法指南](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#rust)

Research implementation of byte-oriented, portable SHA-256. `digest` computes a 32-byte digest. `Sha256::update` accepts sequential chunks and `Sha256::finalize` consumes the state.

The core uses safe Rust and has no runtime dependencies. Lean checks the exact portable software path against the independent byte specification at the recorded revision and feature configuration. [Scope and replay](formal/README.md). This package has research status.
