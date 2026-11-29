# ABC trust and source policy

## Proof claims

Every checked claim identifies its subject and source digests, exact theorem and preconditions, target, features, model, tools, allowed axioms, and limitations. The kernel-only profile audits the full transitive axiom closure against `assurance-policy.json`. This rejects `sorryAx`, any additional native evaluator axiom, and undeclared external axioms. A future native profile requires a separate policy revision and its own trust disclosure. Cryptographic assumptions belong in the theorem statement, with their defined scope.

An approved baseline supplies the expected theorem and specification. It re-extracts the model from fixed Rust input, audits model equivalence and external function semantics, and checks the theorem independently. The compiler, linker, runtime, FFI, and final binary require separate evidence. Functional refinement, memory safety, panic freedom, cryptographic security, and leakage are distinct claims.

## Sources and literature

Records identify original publication or repository, exact edition or revision, language, original license, and scope. Catalog-only records cite primary sources and can describe historical security status. Integrated upstream implementations have reproduction and patch tracking. ABC-maintained adaptations have first-party owners, original-language lineage, a modification log, and explicit support. Only import content with an applicable redistribution grant. Otherwise keep bibliographic data and links. Preserve notices and obtain separate review for ambiguous rights. The repository uses [Apache-2.0](../../LICENSE) for first-party work. The [licensing guide](../governance/licensing.md) lists third-party and distribution boundaries.

## CI and evidence

Pull-request code, dependency generators, build scripts, and proof metaprograms are untrusted executables. Run them on ephemeral workers with minimum permissions and no production credentials. A privileged pull-request-target workflow must never execute candidate code. Pin Actions to immutable commits. The library status comes directly from the executed tests. Changes to proof trust or release policy follow the independent review described in the [governance charter](../governance/charter.md). [CI workflows](../architecture/ci.md)

Untrusted PR, local, reviewed-main, and release are separate domains. A local keyed receipt authenticates execution evidence only when the caller independently provisions the key and executes trusted local code. The optional local runner operates with the caller's filesystem permissions. Keep its receipt keys outside the checkout and away from untrusted jobs. Release requires separately approved tools, reviewed sources, a fresh dependency-closure build, applicable proof and test evidence, and inspection of the exact artifact bytes.
