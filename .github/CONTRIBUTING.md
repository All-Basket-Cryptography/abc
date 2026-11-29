# Contributing to All-Basket Cryptography

[Project home](../README.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security reporting](SECURITY.md)

Contributions can improve an implementation, formal model, independent reference implementation, benchmark, bibliography, translation, or SDK consumer. Use public issues for proposed changes and reproducibility questions, and the security policy for reports that contain sensitive details. [Issues](https://github.com/All-Basket-Cryptography/abc/issues)

## Submit a change

1. Choose an [algorithm](../src/crypto/README.md) and identify the profile, provider, language, build target, and evidence your change affects. Keep related tests and documentation in the same pull request.
2. Cite the edition and sections of the governing specification. For imported materials, record the source language, upstream revision, applicable licenses and notices, and any local modifications. See the [licensing guide](../docs/governance/licensing.md).
3. Run the commands in the relevant language README. For a proof, record the statement, assumptions, source and model digests, tool versions, and axiom audit. For a benchmark, preserve the input sizes, runtime, provider, baselines, trial method, and raw results. Compare outputs before timing. See the [reproducibility guide](../docs/guides/reproducibility.md).
4. Update the canonical English page and any affected translation or navigation link. Follow the [documentation conventions](../docs/guides/writing.md).
5. Open a pull request with the reason for the change, affected interfaces, exact commands and results, and any remaining limits. Follow the review path described in the [governance charter](../docs/governance/charter.md).

## Check your changes

Run the tests for the affected implementation from the repository root. On Windows, load the [ABC environment](../tools/build/README.md#windows-local-storage) first. Use the [CI guide](../docs/architecture/ci.md) to find other language and proof checks.

```sh
cargo +1.92.0 test --locked --manifest-path tools/build/rust/Cargo.toml --workspace
python -B -m unittest discover -s src/crypto/hash/sha256/impl/python -p test_sha256.py
```

First-party contributions use [Apache-2.0](../LICENSE). Submit material you have authority to contribute. Retain applicable third-party notices and provide provenance for externally sourced content.
