# Shared Lean definitions

[Source tree](../README.md) · [Formal verification tools](../../tools/verification/README.md)

[Encoding definitions](Abc/Foundation/Encoding.lean) provide shared byte-oriented operations. [check.py](check.py) compiles selected first-party specifications in isolated build directories. [The toolchain pin](lean-toolchain) records the Lean release. Run `python src/lean/check.py --help` from the repository root for canonical selectors, then use the algorithm spec README to choose the matching replay.

This layer establishes shared model facts. Full source correspondence additionally needs the algorithm's extraction and composition checks, exact source subject and toolchain, and a transitive axiom audit. [Evidence policy](../../docs/security/trust-and-source-policy.md)

共用 Lean 程式放置編碼和規格檢查。各演算法以自己的來源抽取與組合證明核對實作，使用時請留意證據的前提與平台。
