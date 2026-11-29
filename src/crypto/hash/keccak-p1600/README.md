# Keccak-p[1600,24]

[Hash functions / 雜湊總覽](../README.md) · [Implementations / 語言實作](impl/README.md)

## English

Keccak-p[1600,24] permutes a 1,600-bit state of 25 64-bit lanes in a 5×5
grid. Its 24 rounds apply theta, rho, pi, chi and iota. The ABC shared
absorption helper uses a 1,088-bit rate, which XORs a 136-byte block into
the first 17 lanes in little-endian order before applying the permutation.
Choose a complete sponge profile for a digest or XOF. The wrappers provide
the matching domain suffix, final padding and extraction rules.
[FIPS 202 §§ 3–6](https://doi.org/10.6028/NIST.FIPS.202) · [Keccak team's specification summary](https://keccak.team/keccak_specs_summary.html)

The `abc-keccak-p1600` Rust package exposes `keccak_p1600(&mut [u64; 25])`
and `absorb_rate_block(&mut state, &[u8; 136])`. Both update the caller's
state. The shared implementations in 11 languages support the SHA3-256
and SHAKE256 profiles. Use a published profile or a separately reviewed
construction when incorporating this primitive into a protocol.
[Rust package](impl/rust/Cargo.toml) · [SHA3-256](../sha3-256/README.md) · [SHAKE256](../shake256/README.md)

The pinned Charon/Lean replay checks all 24 Rust rounds on arbitrary lane
values, constant and layout correspondence, and arbitrary rate-block
absorption. Wrapper proofs add domain padding and squeezing. The helper
suites and child vectors exercise independent representations and output
boundaries. [Lean specification](spec/README.md) · [Source replay](../../../../tools/verification/keccak/README.md) · [Go tests](impl/go/keccak_test.go) · [Python tests](impl/python/test_keccak.py) · [Shared vectors](../../../../docs/status/sha3-256-shared-keccak-vectors.json)

```sh
python -B tools/verification/keccak/check_source.py --negative-controls
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha3-256 -p abc-shake256
```

The paired benchmark measures the SHA3-256 and SHAKE256 wrappers on fixed
public workloads. The roadmap includes additional language-to-model links
and separate target leakage and timing qualification.
[Paired benchmark](../../../../tools/benchmarks/README.md#paired-sha-3-and-shake-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)

## 繁體中文

Keccak-p[1600,24] 把 1,600 位元狀態排列成 5×5 個 64 位元通道，經過 24 輪 theta、rho、pi、chi 與 iota。ABC 的共用吸收函式固定採用 1,088 位元速率，先以小端序將 136 位元組 XOR 到前 17 個通道，再套用排列。若要產生摘要或可延伸輸出，請使用完整的 SHA3-256 或 SHAKE256，讓對應的域分隔、填充與輸出順序一併生效。
[FIPS 202 §§ 3–6](https://doi.org/10.6028/NIST.FIPS.202) · [SHA3-256](../sha3-256/README.md) · [SHAKE256](../shake256/README.md)

Rust 的 `keccak_p1600` 接受可變的 25 字狀態，`absorb_rate_block` 另接受固定 136 位元組區塊。兩者都直接更新呼叫者的狀態。索引收錄 11 種語言的共用實作入口。
[語言實作](impl/README.md) · [Rust 套件](impl/rust/Cargo.toml)

Lean 驗證擷取出的 Rust 排列每一輪及所有常數，並證明對任意狀態、任意速率區塊都與 FIPS 位元模型一致。SHA3-256 與 SHAKE256 的證明另外處理域填充和輸出。可依上方命令重跑；效能紀錄量測的是兩個公開入口。後續需擴展其他語言的來源證明與目標平台洩漏驗證。
[規格與證明](spec/README.md) · [共用向量](../../../../docs/status/sha3-256-shared-keccak-vectors.json) · [效能重現](../../../../tools/benchmarks/README.md#paired-sha-3-and-shake-measurements) · [驗證計畫](../../../../docs/plan/portfolio-verification.md)
