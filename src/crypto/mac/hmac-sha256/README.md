# HMAC-SHA-256

[Message authentication codes / MAC 總覽](../README.md) · [Implementations / 語言實作](impl/README.md)

## English

HMAC-SHA-256 computes a 32-byte authentication tag from a reusable secret
key and a message. A key longer than 64 bytes is first hashed with SHA-256.
The resulting key material is padded to 64 bytes and XORed with separate
inner and outer pad constants. The outer hash authenticates the inner
digest. Use HMAC for a protocol that names this MAC or uses it as a PRF,
such as HKDF-SHA-256 or PBKDF2-HMAC-SHA-256. Follow the protocol's tag length
and verification rules. Protect the key and any prepared key state.
[RFC 2104 §§ 2–5](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) · [RFC 4231 vectors](https://www.rfc-editor.org/rfc/rfc4231.html#section-4)

Rust offers one-shot `authenticate(key, input)` and `HmacSha256::new`,
`update` and consuming `finalize`. The `prepared-key` feature adds `fork`
for an independent copy of the current state. JavaScript and TypeScript
offer reusable same-key contexts with `reset` and `digest`. The Rust model
admits keys up to `2^61 - 1` bytes and messages up to `2^61 - 1 - 64` bytes
to reserve the inner pad block. The language index identifies API and
packaging differences. [Rust package](impl/rust/Cargo.toml) · [JavaScript API](impl/javascript/README.md) · [TypeScript API](impl/typescript/README.md)

The pinned Rust refinement links HMAC normalization, streaming and final
tags to the verified SHA-256 model. The prepared-state proof checks arbitrary
admissible chunk partitions and preservation on length rejection. The Rust
prepared-key copy is also checked in the PBKDF2 proof. RFC 4231 vectors
exercise the public interface. [Specification and prepared model](spec/README.md) · [Rust refinement](impl/rust/formal/HmacRefinement.lean) · [Reproduction](../../../../tools/verification/hmac-hkdf/README.md) · [Rust vectors](impl/rust/tests/vectors.rs)

```sh
python -B src/lean/check.py hmac
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-hmac-sha256
```

For performance comparisons, choose the workload that matches your use.
The public-input benchmark separates one-shot construction from reuse of
an already prepared key. The roadmap includes direct ECMAScript source
refinement, other language links, compiled leakage and erasure evidence.
[Paired benchmark](../../../../tools/benchmarks/README.md#paired-sha-256-and-hmac-key-state-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md) · [SHA-256](../../hash/sha256/README.md) · [HKDF-SHA-256](../../kdf/hkdf-sha256/README.md) · [PBKDF2-HMAC-SHA-256](../../kdf/pbkdf2-hmac-sha256/README.md)

## 繁體中文

HMAC-SHA-256 使用可重複使用的秘密金鑰，為每則訊息產生 32 位元組標籤。超過 64 位元組的金鑰先用 SHA-256 雜湊，再將金鑰材料補至 64 位元組，分別與內外墊常數做 XOR。外層雜湊會處理內層摘要。適用於明確指定 HMAC 的共享金鑰驗證，也用於 HKDF 與 PBKDF2。比對時依協定處理標籤長度及編碼，且保存的金鑰狀態要與金鑰同等保護。
[RFC 2104 §§ 2–5](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) · [RFC 4231 測試向量](https://www.rfc-editor.org/rfc/rfc4231.html#section-4)

Rust 提供單次 `authenticate` 和 `new`、`update`、`finalize` 的串流入口。啟用 `prepared-key` 後可用 `fork` 複製獨立狀態。JavaScript 與 TypeScript 則可透過 `reset` 重用同一把金鑰。因內層先吸收 64 位元組金鑰墊，Rust 訊息上限比金鑰上限少 64 位元組。
[11 種語言實作](impl/README.md) · [Rust 套件](impl/rust/Cargo.toml)

Lean 將 Rust 的正規化、串流及標籤接到已驗證的 SHA-256，另證明保存的金鑰狀態可正確處理任意合法分段，且超限拒絕會保留原狀態。量測重現需分清單次建構和已準備金鑰的重用兩種情境。後續要擴展 ECMAScript 等語言的直接來源證明、平台洩漏分析，以及金鑰清除證據。
[規格與證明](spec/README.md) · [Rust 測試](impl/rust/tests/vectors.rs) · [效能重現](../../../../tools/benchmarks/README.md#paired-sha-256-and-hmac-key-state-measurements) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
