# BLAKE2b

[Hash functions / 雜湊總覽](../README.md) · [Specification / 規格](spec/README.md) · [Implementations / 語言實作](impl/README.md)

## English

BLAKE2b uses 64-bit words and 12 compression rounds per 128-byte block. The
ABC profile is the sequential, unkeyed function with a digest of 1–64 bytes.
It fits protocols that specify BLAKE2b and an exact output width. The output
width is a parameter of the hash, so both endpoints must agree on it before
processing input. Shorter digests decrease the collision margin. The 11
language entries document their local API and package details.
[RFC 7693 §§ 2–3](https://www.rfc-editor.org/rfc/rfc7693.html#section-2) · [Original BLAKE2 design](https://eprint.iacr.org/2013/322)

The `no_std` Rust implementation supports unkeyed sequential hashing with
digest sizes from 1 to 64 bytes. `Blake2b::new` binds the output length into the
parameter word before any input is processed. The streaming context keeps its
last block pending, even when it is exactly 128 bytes. `finalize` writes a
snapshot digest into an output slice of the configured size. `digest` uses its
output slice length as the requested size. The API checks the 128-bit byte
counter before mutating state and checks output capacity before writing bytes.
[Rust package](impl/rust/Cargo.toml)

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

## 繁體中文

BLAKE2b 使用 64 位元字，每個 128 位元組區塊進行 12 輪壓縮。ABC 的循序、未加金鑰版本可輸出 1 至 64 位元組。輸出長度在初始化時寫入參數，因此協定兩端應在處理訊息前決定同一長度。較短的摘要也會降低碰撞安全餘裕。
[RFC 7693 §§ 2–3](https://www.rfc-editor.org/rfc/rfc7693.html#section-2) · [原始設計論文](https://eprint.iacr.org/2013/322)

Rust 用 `Blake2b::new` 指定長度，`update` 接受分段輸入，`finalize(&self, output)` 可將當下摘要寫入指定大小的緩衝區，並保留串流狀態。單次 `digest(input, output)` 以輸出緩衝區大小決定長度。更新前先檢查 128 位元計數器，寫入前會檢查目的緩衝區。即使最後一區剛好滿 128 位元組，也會保留到最終處理階段。
[11 種語言實作](impl/README.md) · [Rust 套件](impl/rust/Cargo.toml)

測試涵蓋 RFC `abc`、輸出長度差異、空訊息、完整最後一區、128 與 256 位元組附近的所有雙段切法，以及超限時狀態與輸出的保護。Python 差分工具用 `hashlib.blake2b` 核對九種訊息長度及全部 64 種摘要大小。Lean 已驗證最後區塊保留的緩衝算術，後續包含參數、壓縮、串流及原始碼的完整對應，以及目標加速、套件發布與生產環境驗證。
[Lean 緩衝模型](spec/Blake2bBuffer.lean) · [Rust 測試](impl/rust/tests/vectors.rs) · [效能重現](../../../../tools/benchmarks/README.md#profile-portfolio-benchmark) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
