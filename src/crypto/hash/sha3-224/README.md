# SHA3-224

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHA3-224 absorbs bytes into the FIPS 202 Keccak sponge at 144 bytes per block with SHA-3 domain separation. It emits a 28-byte digest. [NIST FIPS 202 Sections 4 and 6.1](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it where a format requires the SHA-3 family and a 224-bit digest.

The 224-bit output limits generic collision work relative to wider SHA-3 profiles. Select a keyed construction when authentication is required.

## Implementation and evidence

Use the ABC profile ID `sha3-224` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha3-224.json)

## 繁體中文

SHA3-224 使用 FIPS 202 的 Keccak sponge、SHA-3 網域分隔與 144 位元組吸收速率，輸出 28 位元組。適用於明訂 SHA3-224 的格式。碰撞防護需求高時可考量較寬的輸出，資料認證則要使用有金鑰的構造。

以 `sha3-224` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
