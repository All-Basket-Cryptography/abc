# Licensing and attribution

[Governance](README.md) · [Project home](../../README.md) · [繁體中文](#授權與來源聲明)

ABC first-party source code, original documentation, and project-authored configuration are offered under **Apache License, Version 2.0**. This adopts Apache-2.0 for first-party work in place of the proposal recorded in the master plan. Use the authoritative English [license text](../../LICENSE) and preserve the project [NOTICE](../../NOTICE) where applicable. The SPDX identifier is `Apache-2.0`. [Apache Software Foundation guidance](https://www.apache.org/legal/apply-license.html)

| Material | Where to find applicable terms and attribution |
| --- | --- |
| First-party ABC source and files | [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE). A file with identified third-party content retains that content's original terms. |
| HACL* and CPython C snapshot | [HACL* license](../../src/crypto/hash/sha256/impl/c/upstream/LICENSE-HACL), [CPython license](../../src/crypto/hash/sha256/impl/c/upstream/LICENSE-CPython), and [pinned revisions and hashes](../../src/crypto/hash/sha256/impl/c/upstream/source.json). |
| Build-time and runtime dependencies | Check the relevant lockfile, provider README, upstream terms, and artifact SBOM or package notices where available. A bundled dependency and a separately installed dependency can have different distribution obligations. |
| Standards, papers, and external test vectors | Refer to the cited publisher and vector provenance. Permission to read a source and permission to redistribute its content are separate. Record the governing edition and applicable terms for any material bundled with ABC. |

When preparing a source or binary distribution, review the exact artifact, dependency closure, and any imported vectors. Carry the applicable license texts and notices into the artifact or its accompanying distribution materials. Preserve third-party credit, redistribution terms, and required modification notices. Validate the packaged bytes and their accompanying records at release time. Historical packages, hashes, and their provenance describe the artifacts that were actually built. See the [release tooling](../../tools/release/README.md) and [source policy](../security/trust-and-source-policy.md).

The existing research package builders predate this adoption. Check and supplement the licenses and notices for each new distribution, including standalone archives and language packages.

## 授權與來源聲明

ABC 第一方原始碼、原創文件與自有設定採 **Apache License, Version 2.0**，第一方授權以本頁決定為準。英文 [LICENSE](../../LICENSE) 為正式條文，依適用條款保留 [NOTICE](../../NOTICE)。SPDX 識別碼為 `Apache-2.0`。

第三方原始碼、依賴、論文、標準與測試向量保留各自的權利與條件。SHA-256 C 的 HACL* 與 CPython 快照附有[來源、版本及雜湊](../../src/crypto/hash/sha256/impl/c/upstream/source.json)，以及 [HACL*](../../src/crypto/hash/sha256/impl/c/upstream/LICENSE-HACL) 和 [CPython](../../src/crypto/hash/sha256/impl/c/upstream/LICENSE-CPython) 授權文件。既有研究套件建置早於本次授權採用。發行時請依成品補齊適用授權和聲明，並核對實際帶入的依賴、素材及修改紀錄。歷史成品仍以當時的內容和雜湊為準。
