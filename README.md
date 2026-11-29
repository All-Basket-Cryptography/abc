# All-Basket Cryptography

**English** · [繁體中文](docs/i18n/zh-Hant/README.md) · [Apache-2.0](LICENSE) · [Cite ABC](CITATION.cff)

All-Basket Cryptography (ABC) is an open-source research and engineering project for studying, implementing, and comparing cryptographic algorithms. Its 46 profiles have entry points in 11 languages across the [original portfolio](docs/plan/multi-language-qualification.md), [extended portfolio](docs/plan/extended-qualification.md), [additional AES AEAD profiles](docs/plan/aes-aead-qualification.md), and [XChaCha profiles](docs/plan/xchacha-qualification.md). Each algorithm connects its specification and research literature to source implementations, package entry points where available, reproducible tests, and the exact scope of proof and performance evidence.

Researchers can examine formal models, rerun source extraction and axiom audits, and cite an exact repository revision. Engineers can compare provider and platform choices, find language-specific integration contracts, and reproduce conformance and benchmark results before choosing a deployment path. The catalog also records historical and emerging algorithms whose integration is at an earlier stage. [Maintained portfolio](docs/plan/multi-language-qualification.md) · [Catalog scope](docs/catalog/README.md)

## Start here

| Goal | Where to start |
| --- | --- |
| Choose an algorithm for a specific task | [Algorithm families and selection](src/crypto/README.md) · [Integration and interoperability](docs/guides/integration.md) |
| Find code in a particular language | [11 language entry points](docs/guides/languages.md) · [SHA-256 SDK packages](src/crypto/hash/sha256/sdk/README.md) |
| Rerun a proof, interoperability check, or fuzz test | [Research reproducibility](docs/guides/reproducibility.md) · [Formal verification tools](tools/verification/README.md) |
| Compare latency, throughput, and trade-offs | [Benchmark methods and commands](tools/benchmarks/README.md) · [Recorded portfolio measurements](docs/plan/portfolio-verification.md#measured-performance) |
| Read or extend published references | [Algorithm and standards matrix](docs/plan/multi-language-qualification.md) · [Registry and source lineage](registry/README.md) · [Citation metadata](CITATION.cff) |
| Check project direction or contribute | [Roadmap and evidence](docs/plan/README.md) · [Contribution guide](CONTRIBUTING.md) · [Security policy](SECURITY.md) |

## Repository map

| Directory | What you will find |
| --- | --- |
| [`docs/`](docs/README.md) | User and research guides, translations, project decisions, governance, evidence, and roadmap. |
| [`src/`](src/README.md) | Category → algorithm → specification, implementation by language, and SDK when available. Also contains shared Lean definitions and runtime research profiles. |
| [`registry/`](registry/README.md) | Canonical identities, literature and standards records, source provenance, evidence, and schemas. |
| [`tools/`](tools/README.md) | Builds, verification and compatibility runners, packaging, and benchmarks. |
| [GitHub Actions](.github/README.md) | Candidate, main, and release-related checks with separate trust boundaries. |

For example, [SHA-256](src/crypto/hash/sha256/README.md) has a shared [specification](src/crypto/hash/sha256/spec/README.md), [original-language and provider-backed implementations by language](src/crypto/hash/sha256/impl/README.md), and [research SDK packages](src/crypto/hash/sha256/sdk/README.md) based on the Rust core. The implementation matrix records actual providers and supported combinations.

## Local checkout

From the repository root, use Git and Python 3.12 or newer for the project tooling. Install the language tools and pinned providers documented by the leaf you want to build. Rust builds use toolchain 1.92.0 for the shared workspace.

```sh
python -m tools.abc_cli doctor --json
python -m tools.abc_cli registry validate --strict
python -m tools.abc_cli status
python -m tools.abc_cli plan --head WORKTREE --output .abc/plan.json
python -m tools.abc_cli docs build
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --workspace --locked --offline
```

The last command assumes the locked dependencies are available locally. Use the [Build guide](tools/build/README.md) for prerequisites and the [reproducibility guide](docs/guides/reproducibility.md) for a targeted verification run. Use the [release guide](tools/release/README.md) for SHA-256 research SDK build and clean-consumer commands.

## Assurance and citation

ABC records standards agreement, source refinement in Lean, conformance, independent differential testing, package behavior, and target-specific measurements as separate evidence. Inspect the exact revision, language, provider, features, and target attached to each result. The assurance policy currently designates no production-approved profiles. Platform qualification, operational key and nonce management, timing analysis, and a supported release decision remain separate work. [Evidence policy](docs/security/trust-and-source-policy.md) · [Qualification and open boundaries](docs/plan/portfolio-verification.md)

Use [CITATION.cff](CITATION.cff) for the software citation. For results and comparisons, record the Git commit, algorithm profile, provider, target, compiler/runtime, and linked evidence. Cite the relevant standards and publications alongside ABC. [Citation and evidence guide](docs/guides/reproducibility.md)

## License and participation

First-party code and documentation are licensed under [Apache License, Version 2.0](LICENSE). Preserve applicable [notices and third-party terms](docs/governance/licensing.md). Contributions from research, industry, education, and independent practitioners are welcome. [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security reporting](SECURITY.md)
