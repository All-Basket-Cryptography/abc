# SHA3-512

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHA3-512 uses the SHA-3 domain and Keccak sponge at a rate of 72 bytes per block. Its fixed output is 64 bytes. [NIST FIPS 202 Sections 4 and 6.1](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it when the containing protocol or digest format requires the 512-bit SHA-3 member.

Its smaller sponge rate can cost throughput relative to shorter SHA-3 members. Reader and writer must agree on the exact digest identifier.

## Implementation and evidence

Use the ABC profile ID `sha3-512` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha3-512.json)

## 繁體中文

SHA3-512 以 SHA-3 網域分隔和每區塊 72 位元組的吸收速率產生 64 位元組摘要。適用於明定此 512 位元方案的協定。吞吐量取決於 provider 與平台，與其他 SHA-3 方案互通前應核對摘要識別碼。

以 `sha3-512` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
