# Shared Rust workspace

[Build setup](../README.md) · [Rust implementations](../../../docs/guides/languages.md#rust)

[Cargo.toml](Cargo.toml) and [Cargo.lock](Cargo.lock) group the maintained portable cores and selected SHA-256 bindings. From the repository root, prepare the pinned dependencies and run the workspace on Rust 1.92.0.

```sh
cargo +1.92.0 fetch --manifest-path tools/build/rust/Cargo.toml --locked
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --workspace --locked --offline
```

Some provider-backed crates and fuzz workspaces carry separate lockfiles and commands. Use the [Rust language index](../../../docs/guides/languages.md#rust) and [fuzz evidence](../../../docs/status/formal-and-fuzz.md) for the exact workspace. Verification, package construction and benchmarking each have a separate runner.
