# IETF ChaCha20-Poly1305

[Authenticated encryption](../README.md) · [Language SDKs](impl/README.md) · [Specification and proof](spec/README.md) · [繁體中文](#繁體中文)

This profile combines [ChaCha20](../../cipher/chacha20/README.md) with the
one-time [Poly1305](../../mac/poly1305/README.md) authenticator. Counter
zero yields the one-time MAC key. Counters 1 through `2^32 - 1` supply
the payload stream. Poly1305 authenticates the AAD and ciphertext with
independent zero padding to 16-byte boundaries and two little-endian
64-bit byte lengths. ABC uses a 32-byte key, 12-byte nonce and
16-byte detached tag. [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)

## Integration and trade-offs

The portable Rust `seal_in_place` returns a tag and
`open_in_place` checks it before decrypting. A wrong tag leaves caller
ciphertext unchanged. The payload is bounded by `(2^32 - 1) × 64`
bytes and by the application's protocol limits. Allocate a unique
nonce per key, bind the required metadata as AAD and account for the
peer's tag placement. Language entries document buffer and error behavior.
[Rust API](impl/rust/src/lib.rs) · [RFC test vector](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8.2)

Addition, XOR and rotation provide efficient software paths without
requiring dedicated AES instructions. Check the target and peer profile
before choosing. Repeated key/nonce pairs repeat both the encryption
stream and one-time authentication key. Key lifecycle and protocol
record limits belong to the application or protocol. For AES-based
wire interoperability, see [AES-256-GCM](../aes256-gcm/README.md).
[RFC 8439 security considerations](https://www.rfc-editor.org/rfc/rfc8439.html#section-4) · [Multi-user security analysis](https://eprint.iacr.org/2023/085)

## Evidence and measurements

Pinned Charon replay and Lean connect the x86-64 Rust seal and open to
the extracted ChaCha20 and incremental Poly1305 APIs. They check the
counter division, six ordered authentication updates, comparison of
all 16 tag bytes and caller ciphertext preservation after a rejected
tag. Rust tests include the published AEAD vector, changed data and
tag rejection. Separate research remains for the compilation boundary,
side-channel behavior, entropy and nonce management, key erasure and
proofs of other source routes. [Source replay](../../../../tools/verification/chacha20-poly1305/README.md) · [Bernstein's ChaCha design](https://cr.yp.to/papers.html#chacha) · [Bernstein's Poly1305-AES paper](https://doi.org/10.1007/11502760_3)

In the Windows x64 Intel i7-12700K and Node 24.12.0 paired Poly1305
update, median seal latency for a 1,024-byte message and 27-byte AAD
changed from 36.51 to 33.47 µs in JavaScript and 39.40 to 31.53 µs in
TypeScript. The report records results against baseline `d1b008c`,
source digests, paired samples and a Node OpenSSL reference. [Recorded samples](../../../../docs/status/poly1305-window-benchmark.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md#paired-poly1305-measurements)

## 繁體中文

此 IETF 認證加密方案使用 ChaCha20 計數器 0 產生一次性 Poly1305
金鑰，從計數器 1 開始處理訊息。認證資料依序包含 AAD、填補、密文、
填補及兩個小端序長度。金鑰、nonce、獨立標籤長度分別是 32、12、16
位元組。同一金鑰下重複 nonce 會同時重複金鑰串流及一次性 MAC 金鑰，
因此協定須負責唯一性和換鑰。

缺少高效 AES 指令的環境可評估其軟體路徑。選用前確認雙方支援的線上
格式、AAD 內容及 [各語言 SDK](impl/README.md) 的錯誤與輸出契約。
上述 1 KiB 配對測量反映特定 Node 平台與版本，不同環境須重測。

[Lean 規格](spec/README.md) 將兩個實際 Rust 提供者連接到公開 API，
驗證完整標籤、錯誤後密文保留、合法輸入的往返，以及來源層的長度限制。
編譯後側通道、金鑰生命週期及其他語言的來源對應仍有研究空間。
