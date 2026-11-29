# All-Basket Cryptography

[en](../../../README.md) · [de](../de/README.md) · [es](../es/README.md) · [fr](../fr/README.md) · [ja](../ja/README.md) · [ko](../ko/README.md) · [pt-BR](../pt-BR/README.md) · [zh-Hans](../zh-Hans/README.md) · **zh-Hant**

All-Basket Cryptography（ABC）是用於實作、驗證與比較密碼學演算法的開放原始碼專案。專案為 146 種方案提供 11 種程式語言的入口。每種方案都指定特定用途的演算法與參數。

## 快速入門

在儲存庫根目錄用 Python 3.12 或更新版本執行下列範例。在 Windows 上執行本機建置或測試前，請先載入 [ABC 環境](../../../tools/build/README.md#windows-local-storage)。

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

指令會輸出 `abc` 的 SHA-256 摘要。

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

先依用途選擇演算法與程式語言。各實作頁面會列出 API、相依套件與驗證指令。

- [依應用情境選擇演算法](../../../src/crypto/README.md)
- [依程式語言查找實作](../../guides/languages.md)
- [整合研究用 SDK](../../../src/crypto/hash/sha256/sdk/README.md)
- [設定建置環境](../../../tools/build/README.md)

## 實作類型與使用範圍

語言索引區分可攜式實作、呼叫密碼函式庫或執行環境的介面，以及獨立封裝的 SDK。可用的實作依方案、程式語言與目標平台而異。

專案產物供研究、教學與評估使用。目前的發行政策尚未核准任何方案用於正式營運環境。相容性測試、Lean 形式化證明與效能量測各有明確的適用範圍。

## 重現驗證結果

- [驗證矩陣與相關標準](../../plan/README.md)
- [研究重現指南](../../guides/reproducibility.md)
- [效能基準與量測方法](../../../tools/benchmarks/README.md)
- [來源與學術文獻登錄](../../../registry/README.md)
- [證據範圍與發行政策](../../security/trust-and-source-policy.md)

## 參與專案

下列指南說明如何參與專案及應遵循的規範。發現漏洞時，請使用安全政策所列的私人通報管道。

- [貢獻指南](../../../.github/CONTRIBUTING.md)
- [行為準則](../../../.github/CODE_OF_CONDUCT.md)
- [安全政策](../../../.github/SECURITY.md)
- [授權條款](../../../LICENSE)
- [如何引用 ABC](../../../CITATION.cff)

本專案首頁提供繁體中文翻譯。所連結的技術文件以英文維護。 [語言與翻譯](../README.md)
