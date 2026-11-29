# Continuous integration

[Architecture](README.md) · [Contributing](../../.github/CONTRIBUTING.md) · [Trust and source policy](../security/trust-and-source-policy.md)

## Pull request checks

The [library security workflow](../../.github/workflows/pr-plan.yml) runs the Rust library workspace, the Rust provider suites and their cryptographic vectors, and the portable Python tests. The job is named `abc-required` on pull requests and merge queues and `abc-main-baseline` on pushes to `main`.

Platform workflows run the appropriate libraries with their own toolchains. Compare the exact provider, input set, and job result when reusing evidence.

| Check | Evidence |
| --- | --- |
| [ECMAScript](../../.github/workflows/ecmascript-byte-views.yml) | JavaScript and TypeScript known answers, byte-view contracts, and invalid-input handling. |
| [Swift provider checks](../../.github/workflows/openssl-profiles-independent-swift.yml) | Native Swift vectors and independent provider comparisons. |
| [Swift research package](../../.github/workflows/swift-package.yml) | The packaged SHA-256 ABI exercised by a separate SwiftPM consumer. |
| [Source proof workflows](../../.github/workflows) | Lean theorem replay, transitive axiom audits, and negative controls for the indicated models. |

## Main diagnostics

The [main assurance workflow](../../.github/workflows/main-assurance.yml) runs two native Windows jobs. SHA-256 is compared with RustCrypto across one-shot and streaming operations. The bounded-add probe compares with a widened arithmetic oracle and exercises the fuzz harness. Each job repeats a seed with an intentionally changed result to check that its comparator rejects it.

The same workflow runs the Linux [SHA-256 and composed proofs](../../.github/workflows/sha256-model.yml) and [Poly1305 source proof](../../.github/workflows/poly1305-model.yml). The jobs report the source, model, and theorems that were checked. See the proof reports for their exact scope.

## Local replay

Run commands from the repository root. On Windows, load the [ABC environment](../../tools/build/README.md#windows-local-storage) first.

```sh
cargo +1.92.0 test --locked --manifest-path tools/build/rust/Cargo.toml --workspace
python -B -m unittest discover -s src/crypto/hash/sha256/impl/python -p test_sha256.py
node src/crypto/hash/sha256/impl/rust/fuzz/run.mjs --native 2
```

The [language guides](../guides/languages.md) identify dependencies and additional tests for each implementation. The [reproducibility guide](../guides/reproducibility.md) explains how to retain proof, test, fuzz, or benchmark evidence.
