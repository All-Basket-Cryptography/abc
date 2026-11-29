# SHA-224

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHA-224 starts from its own initial values, processes 64-byte blocks with SHA-256 compression, and returns 28 digest bytes. [NIST FIPS 180-4 Sections 5.3.2 and 6.3](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it when a file format or protocol fixes the SHA-224 identifier and digest encoding.

Its shorter output lowers generic collision work compared with SHA-256. An unkeyed digest needs a trusted comparison value.

## Implementation and evidence

Use the ABC profile ID `sha224` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha-224.json)

## 繁體中文

SHA-224 以專用初始值搭配 SHA-256 壓縮函數，每個區塊 64 位元組，輸出 28 位元組。適合明訂 SHA-224 的互通格式。請按規範比對演算法識別碼及編碼，並由可信來源取得驗證值。

以 `sha224` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
