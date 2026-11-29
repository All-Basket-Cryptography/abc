# Poly1305

[Message authentication codes / MAC 總覽](../README.md) · [Implementations / 語言實作](impl/README.md)

## English

Poly1305 produces a 16-byte tag with a one-time 32-byte key. It clamps the
low half of the key, treats each block of up to 16 bytes as a little-endian
integer with an appended one bit, and updates a polynomial accumulator
modulo `2^130 - 5`. It adds the high half of the key modulo `2^128` to
form the tag. Supply a fresh and unpredictable one-time key for each
message. ChaCha20-Poly1305 derives this key from a nonce unique under the
encryption key, while
HMAC-SHA-256 supports a reusable key under its own protocol rules.
[RFC 8439 §§ 2.5–2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.5) · [Original Poly1305-AES paper](https://doi.org/10.1007/11502760_3) · [ChaCha20-Poly1305](../../aead/chacha20-poly1305/README.md) · [HMAC-SHA-256](../hmac-sha256/README.md)

The Rust crate accepts a fixed `[u8; 32]` key for one-shot `authenticate`
or `Poly1305::new`. `update` consumes ordered chunks and `finalize`
consumes the state to return `[u8; 16]`. The portable Rust core uses five
26-bit limbs and masked final reduction. The language index describes
all 11 APIs, including other arithmetic layouts and package boundaries.
[Rust package](impl/rust/Cargo.toml) · [Language APIs](impl/README.md)

Pinned Charon/Aeneas and Lean cover the constructor, buffering, arbitrary
chunk partitions, final reduction and serialization, and the public one-shot
tag against RFC 8439. The Rust suite checks the RFC example and reduction
vectors, including split points. The independent Python oracle exercises
the polynomial recurrence. The ECMAScript radix model checks selected
carry bounds under declared assumptions. [Specification and scope](spec/README.md) · [Source replay](../../../../tools/verification/poly1305/README.md) · [Rust vectors](impl/rust/tests/vectors.rs) · [Python oracle](spec/verify.py)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-poly1305
python -B src/crypto/mac/poly1305/spec/verify.py
```

The paired Rust benchmark tracks public 1-byte and larger-message cases
separately. The documented Windows x64 runs measured 64-byte one-shot
tag medians of 35.2–36.2 ns for the candidate and 41.7–43.1 ns for its
baseline. The 1-byte medians moved in the other direction. The roadmap
includes remaining language, runtime leakage and memory-handling evidence.
[Recorded measurement](spec/README.md#rust-streaming-benchmark) · [Benchmark reproduction](../../../../tools/benchmarks/README.md#paired-poly1305-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)

## 繁體中文

Poly1305 使用一次性的 32 位元組金鑰輸出 16 位元組標籤。它對金鑰低半部套用遮罩，將各區最多 16 位元組按小端序解讀並在有效位元組後補一個 1 位元，再對 `2^130 - 5` 做多項式累加和約簡。最後將金鑰高半部加進結果，取模 `2^128` 得到標籤。每則訊息都要使用新的、不可預測的一次性金鑰。ChaCha20-Poly1305 以同一加密金鑰下唯一的 nonce 衍生該次金鑰。
[RFC 8439 §§ 2.5–2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.5) · [ChaCha20-Poly1305](../../aead/chacha20-poly1305/README.md)

Rust 可呼叫 `authenticate`，或由 `Poly1305::new` 建立狀態，分段 `update` 後用 `finalize` 取得標籤並消耗狀態。此路徑採用五個 26 位元肢值及遮罩式最終約簡。其他語言可能用不同的字長與緩衝區介面，可從實作索引查找。
[11 種語言實作](impl/README.md) · [Rust 套件](impl/rust/Cargo.toml)

Lean 已檢查擷取出的 Rust 建構、任意分段、最後區塊和標籤序列化，並證明單次 API 的標籤符合 RFC。獨立 Python 整數運算會核對區塊邊界和隨機輸入。已記錄的效能比較顯示，64 位元組與 1 位元組工作負載的變化方向不同。後續需擴展其他語言的完整對應與實際平台的洩漏和記憶體證據。
[規格與證明](spec/README.md) · [測試向量](impl/rust/tests/vectors.rs) · [效能重現](../../../../tools/benchmarks/README.md#paired-poly1305-measurements) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
