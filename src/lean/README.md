# Shared Lean definitions

[Source tree](../README.md) · [Formal verification tools](../../tools/verification/README.md)

[Encoding definitions](Abc/Foundation/Encoding.lean) provide shared byte-oriented operations. [check.py](check.py) compiles selected first-party specifications in isolated build directories. [The toolchain pin](lean-toolchain) records the Lean release. Run `python src/lean/check.py --help` from the repository root for canonical selectors, then use the algorithm spec README to choose the matching replay.

This layer establishes shared model facts. Full source correspondence additionally needs the algorithm's extraction and composition checks, exact source subject and toolchain, and a transitive axiom audit. [Evidence policy](../../docs/security/trust-and-source-policy.md)
