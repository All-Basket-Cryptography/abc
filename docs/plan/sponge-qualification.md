# Sponge profile qualification

[Qualification index](README.md) · [Profile catalog and SDKs](../../src/internal/providers/sponge/README.md#profiles) · [Benchmark tools](../../tools/benchmarks/README.md)

The portfolio covers 20 byte-aligned profiles across 11 programming
languages. The Keccak-based profiles share Keccak-p[1600] and use the
specified full or reduced rounds. The Ascon profiles use a 320-bit
little-endian state with their own 12-round permutation.

| Construction | Profile coverage | Source literature |
| --- | --- | --- |
| cSHAKE, KMAC, TupleHash and ParallelHash | 14 profiles, including fixed-output and XOF forms at both strengths where specified | [NIST SP 800-185, December 2016 final](https://csrc.nist.gov/pubs/sp/800/185/final) · [Keccak and SHAKE in FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) |
| TurboSHAKE and KangarooTwelve | Four profiles, including 128 and 256 instances of each construction | [RFC 9861 §§2–3 and Appendix A](https://www.rfc-editor.org/rfc/rfc9861.html#section-2) · [KangarooTwelve design and performance](https://eprint.iacr.org/2016/770) |
| Ascon hash and XOF | Ascon-Hash256 and Ascon-XOF128 using the final-standard IVs | [NIST SP 800-232 §5 and Appendix B](https://doi.org/10.6028/NIST.SP.800-232) |

## Verification

The shared fixture contains 150 rows. It combines 137 known results and
13 expected rejections. Its published inputs include NIST SP 800-185
examples, full byte-aligned outputs from RFC 9861, and Ascon reference
KATs at revision `446347f21b209f3921c65ece70027c366cbe1693`.
Supplemental cases exercise SHAKE fallback, output and framing boundaries,
and invalid scalar parameters.
[Fixture](../../src/internal/providers/sponge/vectors.txt) · [NIST examples](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values) · [RFC 9861 §5](https://www.rfc-editor.org/rfc/rfc9861.html#section-5) · [Ascon-Hash256 KAT](https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt) · [Ascon-XOF128 KAT](https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_hash/asconxof128/LWC_XOF_KAT_128_512.txt)

The executables call the exported SDK for each profile. The C and C++
lanes also use Clang undefined-behavior sanitization. Run from the
repository root with the target toolchains available and a fresh evidence
directory. Select Swift on a macOS runner with `--languages swift`.
[Runtime replay driver](../../tools/compatibility/portfolio/sponge.py) · [Per-language prerequisites](../../src/internal/providers/sponge/README.md#build-and-consume)

```sh
python -B -m tools.compatibility.portfolio.sponge --inventory
python -B -m tools.compatibility.portfolio.sponge --output .abc/sponge-replay
```

### Lean model

The executable Lean model covers all 20 profiles. Its proofs establish
Keccak lane-to-bit reference correspondence for both full and last-12-round
schedules, block splitting and rate padding properties, integer and string
encoding round trips, tuple-frame injectivity, and output length and prefix
properties. The framing proof distinguishes positive fixed-length KMAC
input framing from the matching XOF form. The model also specifies the
little-endian Ascon round and sponge and the KT single-node and tree
separator choices. The checker rejects unfinished Lean proofs and runs the
150 shared rows through the model.
[Keccak reference](../../src/crypto/hash/keccak-p1600/spec/KeccakRound.lean) · [Proof guide](../../src/internal/providers/sponge/spec/README.md) · [Profile model](../../src/internal/providers/sponge/spec/SpongeProfiles.lean) · [Framing proofs](../../src/internal/providers/sponge/spec/SpongeFrames.lean) · [Lean replay](../../src/internal/providers/sponge/spec/SpongeVectors.lean)

```sh
python -B src/internal/providers/sponge/spec/check.py
```

The theorems apply to the Lean definitions and stated assumptions. External
KATs establish sampled agreement for the runtime implementations. Full
source-to-model correspondence for each language, computational security
reductions, and target leakage analysis remain separate research obligations.

## Benchmarks

The runner measures warmed one-shot SDK calls over 64, 4,096 and 65,536
public message bytes. Each result is 32 bytes. The workload uses a fixed
public KMAC key, customization, one tuple element, 8,192-byte ParallelHash
leaves and TurboSHAKE domain `0x1f`. Toolchain build, import and fixture
loading are outside the timed loops. The measurement includes the API's
framing, permutation work and result handling.
[Benchmark runner](../../tools/benchmarks/sponge.py) · [Measurement methods](../../tools/benchmarks/README.md#regression-reproduction)

```sh
python -B -m tools.benchmarks.sponge --output .abc/sponge-benchmark
```

Add `--languages` followed by language identifiers to select a subset. The
result directory records raw per-language logs, environment metadata and
a CSV with repetitions, time per operation and throughput. Each lane
reports 60 measurements. Interpret results with the recorded CPU, runtime,
compiler and workload. Repeat on the deployment target for optimization
decisions. Assess secret-dependent behavior with separate target-specific
leakage methods.
[Language identifiers](../../docs/guides/languages.md) · [Timing and leakage evidence](../../tools/benchmarks/README.md#timing-and-leakage-evidence)

### Hosted reference measurements

The initial candidate at `9891319` produced 660 measurements. Its raw
artifacts identify the runner and its CPU. The table shows three
4,096-byte workloads in microseconds per operation. The complete CSV
also records 64- and 65,536-byte inputs for every profile.
[Full CSV](sponge-benchmarks.csv) · [Hosted run and raw results](https://github.com/All-Basket-Cryptography/abc/actions/runs/46266690963)

| Language | cSHAKE128 | KT128 | Ascon-Hash256 |
| --- | ---: | ---: | ---: |
| C | 8.969 | 4.527 | 21.697 |
| C++ | 9.160 | 4.672 | 22.912 |
| C# | 40.579 | 22.169 | 133.159 |
| Go | 30.040 | 15.137 | 27.209 |
| Java | 27.103 | 12.976 | 26.505 |
| JavaScript | 168.347 | 87.688 | 271.422 |
| Kotlin | 30.129 | 15.217 | 26.879 |
| Python | 8589.746 | 4198.217 | 20004.854 |
| Rust | 11.571 | 5.572 | 21.674 |
| Swift | 56.997 | 30.052 | 29.654 |
| TypeScript | 335.035 | 84.356 | 245.113 |

| Runner group | CPU |
| --- | --- |
| C, C++, Go and Rust | AMD EPYC 9V74, Linux x64 |
| JavaScript, TypeScript and Python | AMD EPYC 7763, Linux x64 |
| C#, Java and Kotlin | Intel Xeon 6975P-C, Linux x64 |
| Swift | Apple M1 virtual runner, macOS ARM64 |

The archived C, Go and Rust workloads cycled bytes from 0 to 255. The
other workloads cycled from 0 to 250. The current runner uses 0 to 250
across all lanes. The recorded times include language-specific API and
buffer costs. Use same-host reruns with matched workloads for cross-language
or revision comparisons.

## Next research steps

Refine native and managed source paths into the Lean model and run
target-specific leakage and erasure checks for keyed implementations.
Measure alternate ParallelHash and KT leaf scheduling on representative
targets to quantify the cost of concurrency and SIMD against the portable
paths.
