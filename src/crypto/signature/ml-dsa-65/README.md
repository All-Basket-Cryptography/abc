# Pure deterministic ML-DSA-65

[Digital signatures](../README.md) · [Language SDKs](impl/README.md) · [Specification and evidence](spec/README.md) · [繁體中文](#繁體中文)

ML-DSA-65 is the intermediate FIPS 204 parameter set for a
post-quantum signature scheme based on module lattices. This
profile signs the message with Pure ML-DSA framing and the
deterministic signing option. It takes a 32-byte signing seed,
emits a 1,952-byte public key and a 3,309-byte signature, and
accepts a binary context up to 255 bytes. Use the same context
at signature and verification time. [FIPS 204 and errata](https://csrc.nist.gov/pubs/fips/204/final) · [Ducas et al., CRYSTALS-Dilithium](https://eprint.iacr.org/2017/633)

## Integration and trade-offs

The Rust SDK exposes public-key derivation, signing and verification
with a pinned RustCrypto provider. The native C SDK links AWS-LC
and supplies its deterministic framing through the documented
provider boundary. Select this profile for an application or
protocol that specifies its parameter set, deterministic
option and Pure framing. Reserve space for
larger records, keep seed material secret and handle public-key
containers at the protocol boundary. [Rust SDK](impl/rust/README.md) · [Native C SDK and context contract](spec/README.md) · [RFC 9881 identifiers](https://www.rfc-editor.org/rfc/rfc9881.html)

Deterministic operation allows exact comparison against conformance
vectors. Protocols and providers can have different hedging or
prehash support. Compare compatible signature suites and the
cost of storage, parsing and validating public keys.

## Evidence and measurements

The pinned NIST ACVP projection records reference inputs. Tests
cover signature length, contexts, deterministic repetition and
provider interoperability. The native C receipt includes
published samples and cross-checks with OpenSSL. Full source
refinement, module-ring arithmetic and sampling, termination
for admissible signing executions and compiled leakage remain
open. [ACVP fixture](spec/acvp-fips204-sample.json) · [Native C replay](../../../../tools/compatibility/portfolio/README.md#native-c-post-quantum-supplement)

In the Windows x64 Intel i7-12700K portfolio run with Node
24.12.0 and OpenSSL 3.5.4, verification of a 1,024-byte message
with empty context and key import measured 1,303.13 µs for
JavaScript, 1,293.83 µs for TypeScript and 121.54 µs for direct
Node OpenSSL, all medians. Use the reproducible workload to
measure the signing or verification route you plan to deploy.
[Raw results](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md)

## 繁體中文

ML-DSA-65 是 FIPS 204 的模格後量子簽章。ABC 採 Pure 確定性模式，由
32 位元組種子導出公鑰，產生 3,309 位元組簽章，公鑰長 1,952 位元組。
二進位 context 最長 255 位元組，簽章及驗章須用相同內容。

可用於支援這個參數集與模式的發行物或協定。評估部署時應計入公鑰、
憑證和簽章的傳輸及儲存成本，並確認底層提供者與協定的 context、
預雜湊及金鑰封裝要求。上述量測使用空 context，包含匯入公鑰。

[驗證文件](spec/README.md) 連結 NIST ACVP 樣本、確定性簽章、context
界線與提供者互通測試。未來可補齊模環及取樣精化、合法輸入的簽章終止
模型與編譯後的側通道證據。
