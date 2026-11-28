# Hash functions and extendable output / 雜湊與可延伸輸出

[Cryptography index / 密碼學總覽](../README.md)

## English

Choose the algorithm and output length named by your protocol or file format.
A digest can check a file against a known reference and serve as an input to a
signature scheme. Authenticating data from an untrusted sender requires a
trusted digest reference, a signature, or a shared-key MAC. Password storage
uses a password KDF. [NIST hash functions](https://csrc.nist.gov/projects/hash-functions) · [ABC MACs](../mac/README.md) · [ABC KDFs](../kdf/README.md)

| Algorithm | Selection and API shape |
| --- | --- |
| [SHA-256](sha256/README.md) | FIPS SHA-2, 32-byte output, one-shot and streaming. |
| [SHA-512](sha512/README.md) | FIPS SHA-2, 64-byte output, one-shot and streaming. |
| [SHA3-256](sha3-256/README.md) | FIPS SHA-3 sponge, fixed 32-byte output. |
| [SHAKE256](shake256/README.md) | FIPS SHA-3 XOF, caller-selected output length and sequential reads. |
| [BLAKE2b](blake2b/README.md) | Sequential unkeyed RFC 7693 profile with 1–64 output bytes. |
| [Keccak-p[1600,24]](keccak-p1600/README.md) | Shared in-place permutation and rate-block absorption for SHA3-256 and SHAKE256. |

Each algorithm page links its 11 language implementations and gives the
corresponding proof, vector and performance evidence. FIPS 180-4 specifies the
two SHA-2 profiles. FIPS 202 specifies the sponge, XOF and shared permutation.
[FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) · [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html)

The qualification roadmap includes extending source correspondence to more
language and provider paths, completing the BLAKE2b functional proof, and
repeating performance and leakage checks on selected targets.
[Portfolio verification](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)

## 繁體中文

依協定或檔案格式指定的演算法及輸出長度選用。若有可信的參考摘要，可以用雜湊檢查檔案完整性。要驗證來自不可信來源的資料，應建立摘要的可信來源，或使用數位簽章、共享金鑰 MAC。密碼儲存則使用密碼金鑰衍生函式。
[NIST 雜湊函式](https://csrc.nist.gov/projects/hash-functions) · [訊息驗證碼](../mac/README.md) · [金鑰衍生](../kdf/README.md)

- [SHA-256](sha256/README.md) 與 [SHA-512](sha512/README.md) 屬於 SHA-2，分別輸出 32 與 64 位元組，支援單次及串流輸入。
- [SHA3-256](sha3-256/README.md) 用海綿結構產生固定 32 位元組摘要。[SHAKE256](shake256/README.md) 則由呼叫者依協定決定讀取長度，可連續讀取輸出。
- [BLAKE2b](blake2b/README.md) 提供未加金鑰的循序雜湊，初始化時指定 1 至 64 位元組摘要。[Keccak-p[1600,24]](keccak-p1600/README.md) 是 SHA-3 兩項功能共用的底層排列。

各演算法頁面列出 11 種語言的實作入口，並附上對應的測試、規格、證明與效能量測。後續工作包含擴大其他語言與提供者的原始碼對應證明、完成 BLAKE2b 功能性證明，以及針對實際部署目標重做效能及洩漏驗證。
[整體驗證與適用範圍](../../../docs/plan/portfolio-verification.md) · [效能量測重現](../../../tools/benchmarks/README.md)
