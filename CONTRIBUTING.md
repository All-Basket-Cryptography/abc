# Contributing to All-Basket Cryptography

[Project home](README.md) · [繁體中文](#參與貢獻) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security reporting](SECURITY.md)

Contributions can improve an implementation, formal model, independent oracle, benchmark, bibliography, translation, or SDK consumer. Open an issue for a proposed change or a public reproducibility problem. Use the security policy for reports that contain sensitive details.

1. Choose an [algorithm](src/crypto/README.md) and identify the profile, provider, language, build target, and evidence your change affects. Prefer one reviewable change with its tests and documentation.
2. Cite the edition and sections of the governing specification. For imported materials, record the source language, upstream revision, applicable license and notices, and any local modifications. See the [licensing guide](docs/governance/licensing.md).
3. Run the commands in the relevant language README. For a proof, record the checked statement, assumptions, source and model digests, tool versions, and axiom audit. For a benchmark, preserve the input sizes, runtime, provider, baselines, trial method, and raw results. Compare outputs before timing. See the [evidence guide](docs/guides/reproducibility.md).
4. Keep English and Traditional Chinese summaries consistent when behavior or evidence changes. Existing language-specific API details and published results can remain in their original language. Update links to the shared specification, implementation, and evidence pages.
5. Open a pull request with the reason for the change, affected interfaces, exact commands and results, and any remaining limits. Follow the review path described in the [governance charter](docs/governance/charter.md).

From the repository root, run the registry validator and preview the work selected by the planner.

```sh
python -m tools.abc_cli registry validate --strict
python -m tools.abc_cli plan --head WORKTREE --output .abc/contribution-plan.json
```

First-party contributions use [Apache-2.0](LICENSE). Submit material you have authority to contribute. Retain applicable third-party notices and provide provenance for any externally sourced content.

## 參與貢獻

歡迎提交演算法實作、形式化模型、獨立比對工具、效能資料、文獻、翻譯或 SDK 消費端範例。一般問題可開 GitHub issue。涉及漏洞或敏感內容時，先閱讀[安全通報政策](SECURITY.md)。

1. 從[演算法索引](src/crypto/README.md)選擇目標，標出語言、provider、執行平台、功能組態和受影響的證據。
2. 引用標準版本與章節。引入外部材料時，記錄原始語言、版本、授權、聲明和本地修改。參見[授權指引](docs/governance/licensing.md)。
3. 執行對應語言 README 的命令。證明附上假設、來源雜湊、工具版本、公理稽核與重跑步驟。效能量測附上主機、工具鏈、輸入大小、比較基準、取樣方式與原始資料，先比對結果再計時。參見[重現指引](docs/guides/reproducibility.md)。
4. 更新時維持英文和繁體中文摘要一致。API 細節與既有證據可保留原文，並連回對應規格、實作與驗證頁。
5. PR 說明原因、影響範圍、實際執行命令、結果及剩餘限制，依[治理章程](docs/governance/charter.md)走審查流程。

請只提交你有權提供的材料。第一方貢獻採用 [Apache-2.0](LICENSE)，並保留適用的第三方授權與聲明。
