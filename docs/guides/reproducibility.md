# Reproducing and citing ABC results

[Guides](README.md) · [Evidence records](../status/README.md)

Start with a clean checkout of the revision described by the result. Record the algorithm and parameters, exact provider and feature flags, compiler and runtime, operating system and CPU, and relevant dependency or artifact digests. Use public fixtures and a fresh output directory. Keep raw logs or artifact links with the summary.

| Evidence | Reproduction path | What the result applies to |
| --- | --- | --- |
| Published known answers and independent differential checks | Open the exact [algorithm and language](../../src/crypto/README.md), then run the leaf's commands. Use the [portfolio runner](../../tools/compatibility/portfolio/README.md) for a language sweep. | Tested input sets, provider/version and host. Identify which comparisons use an independent implementation. |
| Lean and source extraction | Use the profile's [verification runner](../../tools/verification/README.md) and pinned toolchain. Keep the theorem, assumptions, source and model digests, negative controls, and transitive axiom audit. | The checked statement and its stated implementation, feature, target and semantics. |
| Native fuzzing or ABI checks | Use the [formal and fuzz record](../status/formal-and-fuzz.md) to reproduce the runner, oracle, seed, corpus and instrumentation on the indicated target. Record completed runs. | Executed runs, instrumentation and error coverage. A test count alone gives limited coverage information. |
| Comparative performance | Follow the [benchmark methods](../../tools/benchmarks/README.md). Compare outputs first, keep operation, payload, and parameter sets fixed, and record warmup, sampling, statistics, provider and platform. | Latency or throughput for those workloads and that environment. Secret-dependent behavior has its own evidence and leakage assumptions. |
| External SDK behavior | Follow the [packaging guide](../../tools/release/README.md) and the exact [SDK leaf](../../src/crypto/hash/sha256/sdk/README.md). Install the artifact into a clean consumer and record the ABI, digest, and outcome. | The built package, its interface and tested OS/architecture, independently of native source results. |

## Example replay

Run from the repository root. On Windows, load the [ABC environment](../../tools/build/README.md#windows-local-storage) first. Select toolchains installed on your host. Substitute your reviewed base and candidate revisions for `<base>` and `<head>`.

```sh
python -m tools.abc_cli doctor --json
python -m tools.abc_cli plan --base "<base>" --head "<head>" --merge-base --output .abc/verification-plan.json
python -m tools.abc_cli run --plan .abc/verification-plan.json --output .abc/verification-run
python -B -m tools.compatibility.portfolio.replay --inventory
python -B -m tools.compatibility.portfolio.replay --languages rust --output .abc/rust-replay
python -B -m tools.compatibility.portfolio.replay --verify .abc/rust-replay
```

The baseline planner selects work from the dependency graph and checks receipts for their execution domain. Use the [evidence policy](../security/trust-and-source-policy.md) to interpret local, candidate, reviewed-main, and release evidence. For exact recent proof scope and hardware measurements, see the [portfolio evidence](../plan/portfolio-verification.md) and [recorded status](../status/README.md).

## Cite software, standards and evidence

Use the author and title in [CITATION.cff](../../CITATION.cff). Include the exact Git commit or released artifact version, a persistent link if available, implementation and target, benchmark or proof command, and supporting evidence identifier. Cite the version and section of the original standard or paper on which each claim depends. Use the [registry](../../registry/README.md) and algorithm guides to trace citations. Cite the provider or imported upstream revision as appropriate. Treat unarchived run URLs as execution locations and record their content digests or saved receipts when reproducibility matters.
