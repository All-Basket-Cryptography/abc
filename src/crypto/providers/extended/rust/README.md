# Extended cryptographic profiles in Rust

[Extended portfolio](../README.md) · [Source](src/lib.rs) · [Lean contracts](spec/README.md) · [Pinned dependencies](Cargo.lock)

The standalone `abc-extended-crypto` crate uses native Rust implementations. It provides a separate module for each profile, for example `abc_extended_crypto::sha512_256` or `abc_extended_crypto::aes128_gcm`. The library is `no_std`, does not allocate, and forbids unsafe code in the first-party wrapper. The dependencies select their own compiled backends. An independent lockfile keeps this crate's dependency changes out of the older portfolio's proof fingerprints.

| Rust modules | Caller contract | Pinned provider |
| --- | --- | --- |
| `sha224`, `sha384`, `sha512_224`, `sha512_256` | `digest(&[u8])` returns 28, 48, 28 or 32 bytes respectively. | [RustCrypto sha2 0.10.9](https://docs.rs/sha2/0.10.9/sha2/) |
| `sha3_224`, `sha3_384`, `sha3_512` | `digest(&[u8])` returns 28, 48 or 64 bytes respectively. | [RustCrypto sha3 0.10.9](https://docs.rs/sha3/0.10.9/sha3/) |
| `shake128` | `digest(input, output)` fills the requested output slice. Zero output is valid. | [RustCrypto sha3 0.10.9](https://docs.rs/sha3/0.10.9/sha3/) |
| `blake2s` | `digest(&[u8])` returns the fixed 32-byte unkeyed sequential profile. | [RustCrypto blake2 0.10.6](https://docs.rs/blake2/0.10.6/blake2/) |
| `hmac_sha384`, `hmac_sha512`, `hmac_sha3_256`, `hmac_sha3_512` | `authenticate(key, input)` returns the full tag. `verify(key, input, tag)` checks that tag through the provider's comparison API. | [RustCrypto hmac 0.12.1](https://docs.rs/hmac/0.12.1/hmac/) |
| `hkdf_sha384`, `hkdf_sha512` | `derive(ikm, salt, info, output)` fills at most 255 times the digest width. Zero output and empty inputs are representable. | [RustCrypto hkdf 0.12.4](https://docs.rs/hkdf/0.12.4/hkdf/) |
| `pbkdf2_hmac_sha384`, `pbkdf2_hmac_sha512` | `derive(password, salt, iterations, output)` accepts 1–2,147,483,647 iterations and 1–268,435,455 output bytes. These are interchange limits shared with the alternative runtimes. Choose the work factor and resources under application policy. | [RustCrypto pbkdf2 0.12.2](https://docs.rs/pbkdf2/0.12.2/pbkdf2/) |
| `aes128`, `aes192` | `encrypt(key, block)` and `decrypt(key, block)` operate on a single 16-byte block with a 16- or 24-byte key. Use an authenticated encryption construction for messages. | [RustCrypto aes 0.9.3](https://docs.rs/aes/0.9.3/aes/) |
| `aes128_gcm` | `seal_in_place` and `open_in_place` use a 16-byte key, a 12-byte nonce and a detached 16-byte tag. Use a unique nonce per encryption under each key. The test harness combines ciphertext and tag for interoperability. | [RustCrypto aes-gcm 0.11.1](https://docs.rs/aes-gcm/0.11.1/aes_gcm/) |

The AES provider has target- and CPU-dependent dispatch. Keep provider version, compiler target and features with any benchmark. Target leakage, machine code correspondence, and policy qualification are separate evidence. The Lean contracts below cover specific standard and wrapper-domain properties. Provider implementation correspondence is still open for this crate.

## Reproduce

Run from the repository root with Rust 1.92.0. Fetch the locked dependencies into the chosen Cargo home once. Subsequent checks can run offline.

```sh
cargo +1.92.0 fetch --locked --manifest-path src/crypto/providers/extended/rust/Cargo.toml
cargo +1.92.0 test --release --locked --offline --manifest-path src/crypto/providers/extended/rust/Cargo.toml
cargo +1.92.0 run --release --locked --offline --manifest-path src/crypto/providers/extended/rust/Cargo.toml --bin abc-extended-kat -- src/crypto/providers/extended/vectors.txt
```

Append a profile ID such as `hkdf-sha384` to replay just those fixture rows. The test runner checks ciphertext preservation when AES-GCM authentication fails. The library boundary tests also check full HMAC tags, GCM size limits, and unchanged KDF output on rejected parameters.

## 繁體中文

此 crate 提供 20 個可獨立引用的模組，使用固定版本的原生 Rust 實作。雜湊與單區塊 AES 使用固定長度輸出，SHAKE、KDF 與 AEAD 使用呼叫者緩衝區。AES-GCM 使用完整 16 位元組標籤和 12 位元組 nonce，同一把金鑰的每次加密都需要唯一 nonce。獨立的 Cargo lockfile 記錄所有相依版本，既有方案的證明路徑可繼續用原本的工具和輸入重跑。

上列命令先取得鎖定依賴，再執行 release 測試與共用測試向量。跨平台比較還要記錄硬體和實際後端。Lean 目前證明獨立規格與可表示範圍，RustCrypto 函式庫內部與編譯成品的對應需要額外證據。
