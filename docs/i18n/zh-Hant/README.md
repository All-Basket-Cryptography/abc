# All-Basket Cryptography 繁體中文

[English](../../../README.md) · [語言索引](../README.md) · [文件總覽](../../README.md) · [Apache-2.0](../../../LICENSE)

All-Basket Cryptography（ABC）是開放原始碼的密碼學研究與工程專案。46 種方案的 11 種語言入口分列於[原有組合](../../plan/multi-language-qualification.md)、[擴充組合](../../plan/extended-qualification.md)、[新增 AES 認證加密組合](../../plan/aes-aead-qualification.md)與 [XChaCha 組合](../../plan/xchacha-qualification.md)。各演算法連到規格、學術文獻、實作、測試與證明。學術讀者可以重跑 Lean 或比較研究假設，工程團隊可以查明實際 provider、SDK 介面及平台限制。

## 依任務開始

| 需求 | 閱讀路徑 |
| --- | --- |
| 選演算法或比較替代方案 | [演算法分類與用途](../../../src/crypto/README.md) · [整合與互通指南](../../guides/integration.md) |
| 找特定語言的程式碼和安裝方式 | [11 種語言索引](../../guides/languages.md) · [SHA-256 SDK](../../../src/crypto/hash/sha256/sdk/README.md) |
| 重跑形式化證明、測試或 fuzz | [研究重現指南](../../guides/reproducibility.md) · [形式化工具](../../../tools/verification/README.md) |
| 評估速度與平台取捨 | [效能量測方法](../../../tools/benchmarks/README.md) · [已量測的工作負載與數據](../../plan/portfolio-verification.md#measured-performance) |
| 撰寫論文或追查學術來源 | [標準與實作矩陣](../../plan/multi-language-qualification.md) · [文獻與來源登錄](../../../registry/README.md) · [引用檔](../../../CITATION.cff) |
| 了解未來方向或參與 | [計畫與里程碑](../../plan/README.md) · [貢獻指南](../../../CONTRIBUTING.md) · [安全通報](../../../SECURITY.md) |

## 專案結構

- [文件](../../README.md)涵蓋設計決策、方案選擇、重現、治理與現況。
- [原始碼](../../../src/README.md)依密碼學類別和演算法組織，再依程式語言找 `impl/`。共用規格位於 `spec/`，有獨立套件介面的演算法才另設 `sdk/`。
- [登錄資料](../../../registry/README.md)保存規格、文獻、來源、授權及證據的機器可讀識別碼。
- [工具](../../../tools/README.md)包含建置、套件、Lean、差分測試、效能以及驗證結果的重跑。
- [GitHub Actions](../../../.github/README.md)說明候選、main 與發行層的檢查。

## 重現與使用範圍

在 repo 根目錄執行下列命令，以 Python 3.12 以上及 Git 檢查環境。各演算法實作頁列出額外的工具鏈與依賴。

```sh
python -m tools.abc_cli doctor --json
python -m tools.abc_cli registry validate --strict
python -m tools.abc_cli status
python -m tools.abc_cli docs build
```

已收錄的執行驗證包含已知答案、獨立差分或外部消費端，具體範圍依語言和 provider 而異。Lean 證明對應列明的來源、規格、平台與假設。量測只適用於記錄中的主機、輸入、工具鏈與操作。正式部署還需確認產物、旁通道、維護與營運條件。 [證據和限制](../../plan/portfolio-verification.md) · [安全與來源政策](../../security/trust-and-source-policy.md)

引用 ABC 時請保存 Git commit、演算法、provider、目標、工具鏈與報告位置，並同時引用對應的標準或論文。第一方程式碼及原創文件採 Apache-2.0，第三方材料保留原授權與聲明。 [引用](../../../CITATION.cff) · [授權說明](../../governance/licensing.md) · [來源聲明](../../../NOTICE)
