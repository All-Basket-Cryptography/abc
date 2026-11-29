# Extended 20-profile qualification

[Roadmap](README.md) · [Native entry points](../../src/crypto/providers/extended/README.md) · [Lean specification contracts](../../src/crypto/providers/extended/rust/spec/README.md) · [Original portfolio](multi-language-qualification.md)

These profiles add to the original 20. The algorithm IDs select fixed interoperable parameters and public language entry points. The rows separately identify variant IVs, digests, key widths, and compositions. Truncating SHA-256 or SHA-512 output does not compute a distinct standardized SHA-2 variant.

| Group | New profiles | Governing source |
| --- | --- | --- |
| SHA-2 | [SHA-224](../../src/crypto/hash/sha224/README.md), [SHA-384](../../src/crypto/hash/sha384/README.md), [SHA-512/224](../../src/crypto/hash/sha512-224/README.md), [SHA-512/256](../../src/crypto/hash/sha512-256/README.md) | [FIPS 180-4 §§5–6](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| Sponge hashes and XOF | [SHA3-224](../../src/crypto/hash/sha3-224/README.md), [SHA3-384](../../src/crypto/hash/sha3-384/README.md), [SHA3-512](../../src/crypto/hash/sha3-512/README.md), [SHAKE128](../../src/crypto/hash/shake128/README.md) | [FIPS 202 §§5–6](https://csrc.nist.gov/pubs/fips/202/final) |
| BLAKE2 | [BLAKE2s-256](../../src/crypto/hash/blake2s/README.md) | [RFC 7693 §§2–3](https://www.rfc-editor.org/rfc/rfc7693.html#section-2) |
| MAC | [HMAC-SHA-384](../../src/crypto/mac/hmac-sha384/README.md), [HMAC-SHA-512](../../src/crypto/mac/hmac-sha512/README.md), [HMAC-SHA3-256](../../src/crypto/mac/hmac-sha3-256/README.md), [HMAC-SHA3-512](../../src/crypto/mac/hmac-sha3-512/README.md) | [RFC 2104 §2](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) · [RFC 4231 §4](https://www.rfc-editor.org/rfc/rfc4231.html#section-4) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) |
| Extract-and-expand KDF | [HKDF-SHA-384](../../src/crypto/kdf/hkdf-sha384/README.md), [HKDF-SHA-512](../../src/crypto/kdf/hkdf-sha512/README.md) | [RFC 5869 §2](https://www.rfc-editor.org/rfc/rfc5869.html#section-2) |
| Password KDF | [PBKDF2-HMAC-SHA-384](../../src/crypto/kdf/pbkdf2-hmac-sha384/README.md), [PBKDF2-HMAC-SHA-512](../../src/crypto/kdf/pbkdf2-hmac-sha512/README.md) | [RFC 8018 §5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) |
| Block cipher | [AES-128](../../src/crypto/cipher/aes128/README.md), [AES-192](../../src/crypto/cipher/aes192/README.md) | [FIPS 197 §§4–5](https://csrc.nist.gov/pubs/fips/197/final) |
| AEAD | [AES-128-GCM](../../src/crypto/aead/aes128-gcm/README.md) | [SP 800-38D §§5–8](https://csrc.nist.gov/pubs/sp/800/38/d/final) |

## Runtime verification

The shared [112 public vectors](../../src/crypto/providers/extended/vectors.txt) cover all profiles. Known answers anchor AES block encryption, AES-GCM and the SHA-2 HMAC variants. Additional cases exercise rate and compression boundaries, empty data, NUL-containing passwords, GCM AAD and tag rejection, and the last valid HKDF block. The vector generator records its public input functions and reference engines. The harnesses call the actual language APIs with the exact bytes. C++ reuses the C EVP provider. Java and Kotlin share a Bouncy Castle backend and Java runtime cryptography. JavaScript, TypeScript, Swift and C can share OpenSSL ancestry. Go, RustCrypto and Bouncy Castle have independent implementations for overlapping operations.

The tested source revision is `4fc7adb339a98cc2aa98a4484139a2af763100b7`. Windows x64 completed all 112 vectors in C, C++, C#, Go, Java, JavaScript, Kotlin, Python, Rust and TypeScript. C and C++ additionally passed a Clang 21.1.8 UBSan trap build. Strict TypeScript 5.9.3 checking passed against Node 24 declarations. Swift 6.1.2 on macOS arm64 and OpenSSL 3.5.9 completed all 112 vectors. In total, 220 profile-language cells executed 1,232 vector checks. Both hosts used fixture SHA-256 `447aebf11a64fb5ecbee5bffd3edffa13ee2033e10ae5f2db08e4c95008c4a45`. [Swift job and artifact](https://github.com/All-Basket-Cryptography/abc/actions/runs/46206214130/job/141169396079)

Use the prerequisites in each [language README](../../src/crypto/providers/extended/README.md). Select only installed toolchains. The runner records each command's outcome and log checksum. The original portfolio runner continues to recognize its prior evidence files.

```sh
python -B -m tools.compatibility.portfolio.extended --inventory
python -B -m tools.compatibility.portfolio.extended --output .abc/extended-windows
python -B -m tools.compatibility.portfolio.extended --languages swift --output .abc/extended-swift
```

## Formal scope

Twenty Lean 4.31.0 theorems cover byte padding, sponge domains and widths, BLAKE2s final-block retention, HMAC key normalization, KDF counter and length bounds, AES schedule indexing, and GCM counter and AAD encoding domains. The [contracts](../../src/crypto/providers/extended/rust/spec/README.md) state their premises and provide replay commands. Correspondence with provider source, complete compression/round semantics, binary side-channel behavior, and security of deployment have separate open requirements.

The Windows replay audited all 20 transitive axiom outputs and found only the allowed Lean axioms. Four local altered-model controls failed for SHAKE domain separation, PBKDF2 indexing, the HKDF block counter, and the GCM payload bound.

## Benchmarks

Run `node tools/benchmarks/extended.mjs` from the repo root. It validates both public APIs and each workload's output before measuring. The [saved run](../status/extended-benchmark-win-x64.json) records 23 workloads for all 20 new profiles, two language entry points and a direct Node comparator. On Windows x64, the Intel Core i7-12700K ran Node 24.12.0 and OpenSSL 3.5.4. Timings are medians in µs per operation.

| Workload | JavaScript | TypeScript |
| --- | ---: | ---: |
| SHA-512/256 | 2.073 | 2.087 |
| HMAC-SHA3-512 | 5.309 | 5.173 |
| AES-128-GCM seal | 3.354 | 3.499 |
| PBKDF2-HMAC-SHA-512, 1,024 rounds, 32 bytes | 336.512 | 336.908 |

These are public-input measurements of exact provider/API combinations. The JSON contains sizes, samples, platform and source digests. It supports repeatable workload comparisons, while rankings across systems and secret-dependent timing need additional evidence. [Benchmark methodology](../../tools/benchmarks/README.md)

## 繁體中文

新增方案涵蓋 SHA-2、SHA-3、SHAKE、BLAKE2s、HMAC、HKDF、PBKDF2、AES 單區塊與 AES-GCM。上表逐一連到參數、文獻、語言入口與工程取捨。已有的 20 個方案沿用原驗證工具；本批用 112 筆共用向量和各語言的邊界測試。

Lean 證明核對規格中的填補、輸出寬度、計數器、索引與其他列明的邊界。完整 provider 原始碼精化仍待補。效能數字附主機、runtime、輸入和原始樣本，使用相同工作負載和實際部署平台重跑才能做對照。
