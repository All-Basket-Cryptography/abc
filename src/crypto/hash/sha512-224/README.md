# SHA-512/224

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHA-512/224 uses SHA-512 compression over 128-byte blocks and the derived SHA-512/224 initial state, then emits the leftmost 28 digest bytes. [NIST FIPS 180-4 Sections 5.3.6 and 6.6](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it for formats that require the SHA-512/224 identifier or its exact 28-byte digest encoding.

SHA-224 and SHA-512/224 have the same output length and separate compression and initialization rules.

## Implementation and evidence

Use the ABC profile ID `sha512-224` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha-512-224.json)

## 繁體中文

SHA-512/224 採用 SHA-512 的 128 位元組區塊與 SHA-512/224 專用初始狀態，輸出 28 位元組。SHA-224 的輸出長度相同，壓縮和初始狀態各自獨立。用於協定固定選用 SHA-512/224 的互通需求。

以 `sha512-224` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
