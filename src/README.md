# Source tree

[Project home](../README.md) · [繁體中文入口](../docs/i18n/zh-Hant/README.md)

- [Cryptographic algorithms](crypto/README.md) group source code by purpose, then by algorithm. Each footprint links its shared specification, implementations, and package entry points if available.
- [Shared Lean definitions](lean/README.md) contain common encodings and checks used by several specifications.
- [Runtime research profiles](runtime/README.md) exercise application entry points using existing cores.

A language leaf owns its API, build, tests, provider choice, and target evidence. Shared specifications record applicability separately from those leaf details. [Language index](../docs/guides/languages.md) · [Assurance policy](../docs/security/trust-and-source-policy.md)

原始碼依用途、演算法、語言查找。跨語言的規格與證明集中在對應演算法，共用 Lean 元件和應用入口各有獨立指南。
