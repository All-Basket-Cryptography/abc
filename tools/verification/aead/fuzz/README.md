# Portable Rust AEAD differential fuzzing

This libFuzzer target checks ABC's portable AES-256-GCM and IETF ChaCha20-Poly1305 against [RustCrypto AES-GCM 0.11.1](https://docs.rs/aes-gcm/0.11.1/aes_gcm/) and [RustCrypto ChaCha20-Poly1305 0.10.1](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/). It compares ciphertext and detached tags, opens the oracle output, and checks that rejected authentication preserves the input buffer byte for byte. A rejected case changes the tag, nonce, associated data or ciphertext. Every run starts with public synthetic cases for both profiles, including empty, partial and complete blocks in associated data and plaintext.

Run the native smoke test from the repository root. On Windows, first configure the [ABC storage environment](../../../build/README.md#windows-local-storage).

```console
node tools/verification/aead/fuzz/run.mjs --native 5
```

For edge-guided fuzzing with AddressSanitizer on Linux, install `cargo-fuzz` 0.13.2 and Rust `nightly-2026-03-30` with `rust-src`, then run:

```console
cargo +nightly-2026-03-30 fetch --locked --manifest-path tools/verification/aead/fuzz/Cargo.toml
node tools/verification/aead/fuzz/run.mjs --asan 30
```

`ABC_FUZZ_TARGET_DIR` reuses the build in `aead/<mode>` across runs. `ABC_FUZZ_SEED` sets the mutation seed, with 95 as the default. Build and engine logs go to `ABC_LOG_DIR` when set, and the result, boot corpus and failure inputs go to `ABC_ARTIFACT_DIR`. With neither setting, look for all output in `.abc/aead-fuzz/run-*`. To replay a retained input, pass its path as the sole argument to the executable recorded in `result.json`.
