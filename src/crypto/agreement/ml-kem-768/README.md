# ML-KEM-768

[Key establishment](../README.md) · [Language SDKs](impl/README.md) · [Specification and proof](spec/README.md) · [繁體中文](#繁體中文)

ML-KEM-768 is the intermediate FIPS 203 parameter set for a
module-lattice-based key encapsulation mechanism. Key generation
produces matching encapsulation and decapsulation keys. Encapsulation
uses fresh randomness and returns a 1,088-byte ciphertext and a
32-byte shared secret. Decapsulation recovers a shared secret using
the holder's private material. A correctly sized ciphertext failing
the reencryption check takes the implicit-rejection path and produces
the designated fallback secret. [FIPS 203 and errata](https://csrc.nist.gov/pubs/fips/203/final) · [Kyber design history](https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf)

## Integration and trade-offs

The encapsulation key is 1,184 bytes. ABC Rust uses `public_key`,
`encapsulate` and `decapsulate` with the seed-based form of private
material (`d || z`, 64 bytes). The native C route provides a
2,400-byte expanded decapsulation key. Select the exact language
interface and the application's key container before integration.
The Rust SDK uses fresh provider randomness and reports entropy
failure. Its ciphertext length errors are distinct from implicit
rejection of an altered valid-width ciphertext. Confirm key and
protocol authentication outside the KEM. [RustCrypto-backed Rust SDK](impl/rust/README.md) · [Native C profile and vectors](spec/README.md) · [RFC 9935 key formats](https://www.rfc-editor.org/rfc/rfc9935.html)

The public key and ciphertext are larger than traditional X25519
public values. When evaluating post-quantum deployment, include
entropy availability, framing capacity, provider pinning and
failure behavior in the decision. Follow the protocol's combiner
and transcript rules if pairing with [X25519](../x25519/README.md).

## Evidence and measurements

Lean checks canonical packing and integer rounding, recompression
and exact cyclic error bounds for 4- and 10-bit coefficients.
Native C tests cover pinned public NIST ACVP samples, the RFC 9935
key example, implicit rejection and independent OpenSSL exchanges.
Rust release tests also cover public-key conformance, shared-secret
round trips and implicit rejection. Full ring arithmetic, sampling,
decapsulation correspondence, entropy and compiled leakage remain
separate research targets. [Coefficient proof](spec/README.md#coefficient-compression-proof) · [Pinned ACVP fixture](spec/acvp.json) · [Native C replay](../../../../tools/compatibility/portfolio/README.md#native-c-post-quantum-supplement)

On Windows x64 with an Intel i7-12700K, Node 24.12.0 and OpenSSL
3.5.4, the decapsulation workload starts from a 64-byte seed and
a 1,088-byte ciphertext. Median latency was 812.23 µs for the
JavaScript route, 816.02 µs for TypeScript and 60.00 µs for the
direct Node OpenSSL comparison. The report records the runner,
workload and sample ranges. Include key representation in any
comparison. [Recorded results](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md)

## 繁體中文

ML-KEM-768 是 FIPS 203 標準化的模格後量子金鑰封裝方案。封裝公鑰
長 1,184 位元組、密文長 1,088 位元組，共享祕密長 32 位元組。
長度正確但重加密驗證失敗的密文會導出隱式拒絕祕密。協定仍需進行
身分認證、交握綁定並處理後續認證失敗。

Rust SDK 接受 64 位元組 `d || z` 種子，C 提供擴展解封裝金鑰的
介面。各語言的金鑰封裝、亂數來源、錯誤與提供者可能不同，部署時
也須計入較大的握手資料、記憶體和解析成本。上述量測從種子開始，
其他匯入或快取策略須另外量測。

[Lean 與測試文件](spec/README.md) 記錄係數捨入、編碼正規性、量化
誤差及 ACVP 向量來源。整套環運算、取樣、解封裝原始碼精化和編譯後
側通道仍待驗證。
