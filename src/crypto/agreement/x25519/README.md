# X25519

[Key establishment](../README.md) · [Language SDKs](impl/README.md) · [Specification and proof](spec/README.md) · [繁體中文](#繁體中文)

X25519 applies scalar multiplication on Curve25519's Montgomery
u-coordinate over the prime field with modulus `2^255 - 19`. RFC
7748 specifies little-endian inputs, scalar clamping, the coordinate's
high-bit rule and acceptance of noncanonical coordinate aliases. ABC
derives a 32-byte public value from private bytes and accepts a 32-byte
peer public value to derive a shared secret. Its shared-secret API
rejects an all-zero result. [RFC 7748 §§5–6](https://www.rfc-editor.org/rfc/rfc7748.html#section-5) · [Bernstein's Curve25519 paper](https://iacr.org/archive/pkc2006/39580209/39580209.pdf)

## Integration and trade-offs

The portable Rust `public_key` uses the fixed base point and
`shared_secret` returns the raw result on success. Generate private
bytes with a cryptographic RNG and authenticate the peer through
the protocol. Feed the result and required transcript inputs into
the protocol's KDF, such as [HKDF-SHA-256](../../kdf/hkdf-sha256/README.md).
Use the encoding required by the peer at the edge of the SDK.
RFC 8410 defines key-container identifiers where a provider uses them.
[Rust API](impl/rust/src/lib.rs) · [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html)

Compact public values and a regular Montgomery ladder are useful
for classical ephemeral key exchange. X25519 relies on a classical
elliptic-curve hardness assumption. Follow a specified post-quantum
or hybrid protocol where required. See
[ML-KEM-768](../ml-kem-768/README.md) for the different encapsulation
interface.

## Evidence and measurements

The portable Rust implementation has a five-limb radix-`2^51`
representation and a fixed 255-step ladder. Lean checks the
high-term reduction and canonical threshold, five-limb carry
bounds, three-sweep normalization and inversion exponent.
A shared input model checks the coordinate masking and complete
alias classes. RFC iteration and Alice/Bob vectors, low-order
rejection and OpenSSL exchanges cover the published SDK behavior.
Exact arithmetic and ladder source refinement, peer authentication
and target leakage or secret erasure need further evidence.
[Proof and test commands](spec/README.md) · [Shared input proof](../../providers/formal/README.md) · [RFC 7748 test vectors](https://www.rfc-editor.org/rfc/rfc7748.html#section-5.2)

One Windows x64 i7-12700K run with Node 24.12.0, OpenSSL 3.5.4 and Noble
curves 2.4.0 measured 65.0 µs median for the ABC OpenSSL-backed
shared-secret operation, including key import, and 798.1 µs for the
Noble comparator. The sample records warmup, batches and variability.
[Curves benchmark and reproduction](../../../../docs/plan/remaining-profiles-evidence.md#reproducible-performance-sample) · [Benchmark methodology](../../../../tools/benchmarks/README.md)

## 繁體中文

X25519 在模數 `2^255 - 19` 的質數域上執行 Montgomery u 座標純量乘法。
RFC 7748 定義小端序編碼、私鑰純量遮罩、公開值最高位清除及等價編碼
的處理。ABC 金鑰協議接受雙方的 32 位元組資料，並拒絕全零共享結果。

使用方法是以密碼學安全的亂數來源取得私密材料，由協定驗證對端並將
公開值及交握記錄依規範綁入 KDF。其公鑰精簡，適合規定 X25519 的
傳統交握，後量子遷移採用協定指定的封裝機制或混合方案。上述測量包含
金鑰匯入成本，適合比較特定 Node 路徑。

[規格與證明](spec/README.md) 涵蓋進位、正規化、輸入別名和反元素指數，
測試包含 RFC Alice/Bob 與低階點拒絕案例。後續工作包括 Rust 欄位與
完整梯形運算的原始碼精化、各語言對應，以及原生計時與金鑰清除。
