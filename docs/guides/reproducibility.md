# Reproducing and citing ABC results

[Guides](README.md) · [繁體中文](#研究重現與引用)

Start with a clean checkout of the revision described by the result. Record the algorithm and parameters, exact provider and feature flags, compiler and runtime, operating system and CPU, and relevant dependency or artifact digests. Use public fixtures and a fresh output directory. Keep raw logs or artifact links with the summary.

| Evidence | Reproduction path | What the result applies to |
| --- | --- | --- |
| Published known answers and independent differential checks | Open the exact [algorithm and language](../../src/crypto/README.md), then run the leaf's commands. Use the [portfolio runner](../../tools/compatibility/portfolio/README.md) for a language sweep. | Tested input sets, provider/version and host. Identify which comparisons use an independent implementation. |
| Lean and source extraction | Use the profile's [verification runner](../../tools/verification/README.md) and pinned toolchain. Keep the theorem, assumptions, extracted model digest, negative controls, and transitive axiom audit. | The checked statement and its stated implementation, feature, target and semantics. |
| Native fuzzing or ABI checks | Open the [formal and fuzz record](../status/formal-and-fuzz.md), then reproduce the runner, oracle, seed, corpus and instrumentation on the indicated target. | Executed runs, instrumentation and error coverage. A test count alone gives limited coverage information. |
| Comparative performance | Follow the [benchmark methods](../../tools/benchmarks/README.md). Compare correctness first, keep operation, payload, and parameter sets fixed, and record sample distributions, provider and platform. | Latency or throughput for those workloads and that environment. Secret-dependent behavior has its own evidence and leakage assumptions. |
| External SDK behavior | Follow the [packaging guide](../../tools/release/README.md) and the exact [SDK leaf](../../src/crypto/hash/sha256/sdk/README.md). Record artifact digests and install into a clean consumer. | The built package, its interface and tested OS/architecture, independently of native source results. |

## Example replay

Run from the repository root. Select only toolchains installed on your host. For a verification plan tied to commits, substitute your reviewed base and candidate revisions for `<base>` and `<head>`.

```sh
python -m tools.abc_cli doctor --json
python -m tools.abc_cli plan --base <base> --head <head> --merge-base --output .abc/verification-plan.json
python -m tools.abc_cli run --plan .abc/verification-plan.json --output .abc/verification-run
python -B -m tools.compatibility.portfolio.replay --inventory
python -B -m tools.compatibility.portfolio.replay --languages rust --output .abc/rust-replay
python -B -m tools.compatibility.portfolio.replay --verify .abc/rust-replay
```

The baseline planner selects work from the dependency graph and checks receipts for their execution domain. Use the [evidence policy](../security/trust-and-source-policy.md) to interpret local, candidate, reviewed-main, and release evidence. For exact recent proof scope and hardware measurements, see the [portfolio evidence](../plan/portfolio-verification.md) and [recorded status](../status/README.md).

## Cite software, standards and evidence

Use the author and title in [CITATION.cff](../../CITATION.cff). Include the exact Git commit or released artifact version, a persistent link if available, implementation and target, benchmark or proof command, and supporting evidence identifier. Cite the version and section of the original standard or paper on which each claim depends. Use the [registry](../../registry/README.md) and algorithm guides to trace citations. Cite the provider or imported upstream revision as appropriate. Treat unarchived run URLs as execution locations and record their content digests or saved receipts when reproducibility matters.

## 研究重現與引用

先取得證據對應的修訂版，記下演算法、參數、provider、功能組態、目標、依賴和工具鏈。每次重跑用新目錄，保留公開輸入、命令、原始輸出與雜湊。論文可以從 [CITATION.cff](../../CITATION.cff) 取得引用資訊，並附 Git commit、主要規格的版本與章節、硬體與證據紀錄。

- 比對測試分別記錄已知答案、獨立實作與平台。可用[多語言重跑器](../../tools/compatibility/portfolio/README.md)核對命令及雜湊。
- 形式化結果附上定理、前提、來源及模型雜湊、擷取工具與公理稽核。參見[驗證工具](../../tools/verification/README.md)。
- Fuzz 保存種子、語料、比對器、儀器設定和實際執行數。[現有驗證紀錄](../status/formal-and-fuzz.md)
- 效能先確認結果一致，再記錄工作負載、warm-up、取樣與統計。吞吐和延遲的資料適用於該量測條件。[量測方法](../../tools/benchmarks/README.md)
- SDK 用實際成品在乾淨專案安裝，記錄 ABI、平台、套件雜湊與外部消費端結果。[套件重現](../../tools/release/README.md)
