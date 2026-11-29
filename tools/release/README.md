# Research release and packaging

[Tools](../README.md) · [SDK entry points](../../src/crypto/hash/sha256/sdk/README.md) · [Licensing](../../docs/governance/licensing.md)

The CLI builds and tests Rust, npm, Go, and Java SHA-256 research artifacts. Other research SDKs have purpose-built scripts and platform requirements documented in their own directories. Use a fresh output path and a clean external consumer. Run these examples from the repository root.

```sh
python -m tools.abc_cli package --sdk rust --output dist
python -m tools.abc_cli consumer-test --sdk rust --artifact dist/abc-sha256-0.1.0.crate
python -m tools.abc_cli package --sdk npm --output dist
python -m tools.abc_cli consumer-test --sdk npm --artifact dist/abc-cryptography-research-0.1.0.tgz
```

Pass `--browser PATH` to the npm consumer to include a Chromium check. On Windows amd64, the following research path prepares and verifies the currently supported release and consumer configurations.

```sh
python -m tools.abc_cli conformance --output dist/conformance
python -m tools.abc_cli release prepare --profile research --output dist/research
python -m tools.abc_cli release verify --manifest dist/research/release-set.json
```

The manifest, software bill of materials (SBOM), and provenance record the exact artifact bytes and inputs. Before distributing a new artifact, confirm its provenance, Apache-2.0 license and applicable third-party notices, dependencies, interoperability, installation in a clean consumer project, and approval record. [Acceptance record](../../docs/status/acceptance.md) · [Licensing and attribution](../../docs/governance/licensing.md) · [Trust policy](../../docs/security/trust-and-source-policy.md)
