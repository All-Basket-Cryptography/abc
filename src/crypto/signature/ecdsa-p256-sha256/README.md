# Deterministic ECDSA P-256 with SHA-256

[Digital signatures](../README.md) · [Language SDKs](impl/README.md) · [Specification and evidence](spec/README.md) · [繁體中文](#繁體中文)

ECDSA signs a hash as a pair of scalars on P-256. This profile hashes
the message with SHA-256 and uses RFC 6979's deterministic
HMAC-SHA-256 sequence for the signing scalar. Unusable candidates
advance the sequence. It derives a public key from a 32-byte
big-endian private scalar in the curve's legal range and emits a
64-byte fixed-width big-endian `r || s` signature. [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) · [NIST SP 800-186](https://csrc.nist.gov/pubs/sp/800/186/final) · [RFC 6979 §3.2](https://www.rfc-editor.org/rfc/rfc6979.html#section-3.2)

## Integration and trade-offs

Use the route where the surrounding protocol accepts these P-256
and SHA-256 choices. The Rust API emits a 65-byte uncompressed
SEC 1 public key and verifies with a valid 33-byte compressed or
65-byte uncompressed key. It checks point encoding and scalar
ranges, accepts both S representatives and preserves the RFC 6979
signing output. Convert DER at the protocol boundary where required
and apply that protocol's low-S rules explicitly. Sign the raw
message expected by this profile. [SEC 1 v2.0](https://www.secg.org/sec1-v2.pdf) · [Rust profile and API](spec/README.md)

Deterministic nonce derivation gives repeatable conformance vectors
without a fresh nonce RNG per operation. Private scalar generation,
side-channel resistance and fault handling remain implementation
concerns. Keep signature representation and protocol-specific
malleability rules explicit when comparing providers.

## Evidence and measurements

Release suites record RFC 6979 SHA-256 known answers, invalid
encodings and keys, and OpenSSL verification in both directions.
Some language suites exercise retry-state transitions using
forced candidates. The Rust adapter delegates P-256 arithmetic,
hashing and signing to a pinned RustCrypto dependency. Complete
provider and API refinement, retry correspondence, target
leakage and key erasure are open. [RFC 6979 Appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5) · [Provider and runtime evidence](../../../../docs/plan/remaining-profiles-evidence.md#provider-and-runtime-evidence)

In the recorded Windows x64 i7-12700K and Node 24.12.0/OpenSSL 3.5.4
portfolio run, verification of a 1,024-byte message including key
import had medians of 1,559.28 µs for JavaScript, 1,492.16 µs for
TypeScript and 77.70 µs for direct Node OpenSSL. These are
verification costs under their recorded API policies. [Raw results](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md)

## 繁體中文

此方案以 P-256 搭配 SHA-256，依 RFC 6979 的 HMAC 序列決定簽章純量。
私鑰是合法範圍內的 32 位元組大端序值，簽章是兩個大端序純量並接
而成的 64 位元組固定寬度格式。Rust 以 SEC 1 非壓縮格式輸出公鑰，
驗章接受符合規格的壓縮或非壓縮公鑰。

適合需與 P-256 生態互通的簽章。協定若使用 DER 或要求 low-S，須依
協定處理這些規則。確定性使測試可重現，安全的私鑰產生及目標平台的
側通道防護仍須驗證。上述數字是包含匯入的驗章延遲，簽章請另行量測。

[規格與重跑](spec/README.md) 提供 RFC 向量和跨提供者測試，部分語言
也檢查重試狀態。仍有待完成的研究包括提供者與 API 精化、重試狀態
的完整對應及編譯後的側通道。
