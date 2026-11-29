# Shared Lean definitions

[Source tree](../README.md) · [Formal verification tools](../../tools/verification/README.md)

[Encoding definitions](Abc/Foundation/Encoding.lean) provide shared byte-oriented operations. [check.py](check.py) compiles selected first-party specifications in isolated build directories. [The toolchain pin](lean-toolchain) records the Lean release. Run `python src/lean/check.py --help` from the repository root for canonical selectors, then use the algorithm spec README to choose the matching replay.

Pass several selectors in one invocation to compile shared imports once.
Independent proofs run concurrently after their dependencies finish.
Use `--jobs 1` for a serial replay or set a lower worker count on a
memory-constrained host. Every invocation uses a fresh build directory.

```sh
python -B src/lean/check.py sha256 hmac hkdf pbkdf2 x25519
```

The checker requires the pinned Lean version and treats incomplete
proofs as errors. When a model prints a theorem's transitive axioms, the
checker accepts only the standard kernel axioms `propext`,
`Classical.choice` and `Quot.sound`.

This layer establishes shared model facts. Full source correspondence additionally needs the algorithm's extraction and composition checks, exact source subject and toolchain, and a transitive axiom audit. [Evidence policy](../../docs/security/trust-and-source-policy.md)
