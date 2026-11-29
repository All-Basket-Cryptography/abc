# SHA-384

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHA-384 uses the SHA-512 compression function on 128-byte blocks with its own initial state. It serializes the first six 64-bit state words as a 48-byte digest. [NIST FIPS 180-4 Sections 5.3.4 and 6.5](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use the profile for protocols that name SHA-384 directly or as a digest dependency in a matching HMAC and key schedule.

The exact SHA-384 initial state matters for interoperability even in an application that already supports full SHA-512.

## Implementation and evidence

Use the ABC profile ID `sha384` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha-384.json)

## 繁體中文

SHA-384 沿用 SHA-512 的 128 位元組壓縮區塊，採用專用初始狀態，最後序列化前六個 64 位元字，輸出 48 位元組。可用於指定 SHA-384 的摘要、HMAC 或金鑰排程。互通時須核對演算法識別碼及驗證值來源。

以 `sha384` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
