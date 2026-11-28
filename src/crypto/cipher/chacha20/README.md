# IETF ChaCha20

[Symmetric cipher primitives](../README.md) · [Language SDKs](impl/README.md) · [Specification and proof](spec/README.md) · [繁體中文](#繁體中文)

ChaCha20 is an addition, rotation and XOR stream cipher. The IETF
variant constructs a 16-word state from constants, a 32-byte key,
a 12-byte nonce and a 32-bit counter. A block applies ten double
rounds, adds the initial state and serializes 64 bytes in little-endian
order. The stream transform XORs these bytes with the caller's data.
[RFC 8439 §§2.1–2.4](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.1) · [Bernstein's original design](https://cr.yp.to/papers.html#chacha)

## Integration and trade-offs

The portable Rust `apply_keystream` accepts an initial counter and
modifies the mutable buffer in place. It determines the needed block
count before the first write and rejects an input that would use a
counter above `2^32 - 1`. Partial terminal blocks use just the
required prefix of the corresponding keystream block. Avoid overlap
between the counter ranges of any stream segments with the same key
and nonce. Use [ChaCha20-Poly1305](../../aead/chacha20-poly1305/README.md)
for a protocol that needs confidentiality and message authentication.
[Rust API](impl/rust/src/lib.rs) · [RFC 8439 security considerations](https://www.rfc-editor.org/rfc/rfc8439.html#section-4)

The arithmetic is suitable for efficient software and vectorization.
IETF counters and nonce encoding are part of the wire profile. Other
ChaCha variants require separate compatibility testing. The language
entries identify the exact portable or provider route, its counter
and error contract, and the test command.

## Evidence and measurements

Pinned Charon and Aeneas extraction connects the actual public Rust
API to the exact RFC block and stream results, including termination,
partial blocks, counter exhaustion and unchanged caller bytes on
rejection. The separate Lean word-output model checks the JavaScript
and TypeScript aligned-word and tail strategy with abstract 32-bit
little-endian operations. Source correspondence for those implementations,
optimized schedule and compiled leakage continue to require evidence.
[Source replay and tests](../../../../tools/verification/chacha20/README.md) · [RFC block and cipher vectors](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.4.2)

On Windows x64 with an Intel Core i7-12700K and Node 24.12.0, the
paired word-output benchmark at 1,024 bytes changed median JavaScript
latency from 12.03 to 9.22 µs and TypeScript from 10.93 to 8.48 µs.
The workload includes restoring the destination. Direct Node OpenSSL
measured 2.57–2.79 µs. [Paired samples and digests](../../../../docs/status/chacha20-word-output-benchmark.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md#paired-chacha20-and-chacha20-poly1305-measurements)

## 繁體中文

ChaCha20 以 32 位元加法、旋轉及 XOR 運算產生金鑰串流。IETF 版本固定
256 位元金鑰、96 位元 nonce 與 32 位元區塊計數器，單一區塊產生 64
位元組。Rust 入口先檢查計數器與資料範圍，合規才寫入，末端片段只
使用所需的串流長度。跨多段資料使用相同金鑰與 nonce 時，必須避免
計數器區間重疊。需要防止訊息遭竄改時請選
[ChaCha20-Poly1305](../../aead/chacha20-poly1305/README.md)。

[來源與模型證明](spec/README.md) 涵蓋 Rust 區塊與完整串流，
另有 JavaScript 和 TypeScript 字組及尾端輸出模型。上面數據比較
同平台的字組輸出改版，其他語言及平台可依各 SDK 的可重現指令量測。
未來可補齊 ECMAScript 來源對應、最佳化後端與編譯後的側通道證據。
