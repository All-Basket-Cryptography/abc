# Extended profile contracts

[Rust implementation](../README.md) · [Lean source](Contracts.lean)

`Contracts.lean` describes fixed profile parameters and byte-level obligations for the twenty extended profiles. The keyed proofs quantify over a hash or MAC provider with the explicitly declared output width.

| Profiles | Checked obligations | Standard |
| --- | --- | --- |
| SHA-224, SHA-384, SHA-512/224, SHA-512/256 | Byte-aligned padding aligns even when a second block is needed. Output widths fit the selected compression block. | [FIPS 180-4 §§5–6](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| SHA3-224, SHA3-384, SHA3-512, SHAKE128 | Rate and capacity sum to 1600 bits. A partial final block has the exact rate width. Distinct SHA3 and SHAKE domains remain distinct when the final pad bit shares their byte. | [FIPS 202 §§5–6](https://csrc.nist.gov/pubs/fips/202/final) |
| BLAKE2s | Positive input always leaves a pending final block of 1–64 bytes. An exact block multiple keeps the final full block for the final flag. | [RFC 7693 §3](https://www.rfc-editor.org/rfc/rfc7693.html#section-3) |
| Four HMAC profiles | Short and hashed-long keys normalize to the block width. The complete tag has the hash width. | [RFC 2104 §2](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) |
| HKDF-SHA384 and HKDF-SHA512 | Accepted lengths fit the one-byte block counter, expansions have exact requested length, and excessive lengths are rejected. | [RFC 5869 §2](https://www.rfc-editor.org/rfc/rfc5869.html#section-2) |
| PBKDF2-HMAC-SHA384 and PBKDF2-HMAC-SHA512 | Block indices are nonzero and encode in exactly four bytes. The XOR accumulator has the PRF width, accepted derivation has the requested output width, and invalid parameters are rejected. | [RFC 8018 §5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) |
| AES-128 and AES-192 | Expanded word indices are in bounds for all AddRoundKey operations. The schedule's word dependencies precede the word they produce. | [FIPS 197 §5](https://csrc.nist.gov/pubs/fips/197/final) |
| AES-128-GCM | Admitted block counters remain in the permitted 32-bit interval and admitted AAD lengths encode as 64-bit bit counts. | [NIST SP 800-38D §§6–7](https://csrc.nist.gov/pubs/sp/800/38/d/final) |

Use Lean 4.31.0 from the repository root.

```sh
lean -DwarningAsError=true src/crypto/providers/extended/rust/spec/Contracts.lean
```

The output enumerates the transitive axioms for the exported claims. The deductive scope is the independent models and the stated provider hypotheses. Compression and permutation semantics, AES round and GHASH correctness, and correspondence with native provider code or compiled backends remain separate obligations.

## 繁體中文

Lean 檢查規格參數、填補長度、區塊索引、KDF 輸出寬度及參數拒絕，涵蓋全部 20 個方案的已列性質。HMAC、HKDF 與 PBKDF2 的定理依指定雜湊或 MAC 寬度為前提。規格模型與原生 provider 的抽取等價、密碼學安全及機器碼側通道需由另外的證據建立。
