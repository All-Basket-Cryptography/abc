# All-Basket Cryptography

**en** · [de](docs/i18n/de/README.md) · [es](docs/i18n/es/README.md) · [fr](docs/i18n/fr/README.md) · [ja](docs/i18n/ja/README.md) · [ko](docs/i18n/ko/README.md) · [pt-BR](docs/i18n/pt-BR/README.md) · [zh-Hans](docs/i18n/zh-Hans/README.md) · [zh-Hant](docs/i18n/zh-Hant/README.md)

All-Basket Cryptography (ABC) is an open-source research project for implementing, studying, and comparing cryptographic algorithms. It covers **167 profiles across 11 programming languages**, including hashes, authenticated encryption, one-time passwords, signatures, key agreement, and key derivation. Use ABC to inspect an implementation, compare its output with published vectors, or reproduce a proof or performance result for an exact revision.

## Quick start

From the repository root, run this example with Python 3.12 or newer. It uses the portable Python SHA-256 implementation and Python's standard library. For local Windows builds and tests, load the [ABC environment](tools/build/README.md#windows-local-storage) first.

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

The command prints this SHA-256 digest for `abc`.

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

## Find an implementation

| If you want to | Start with |
| --- | --- |
| Pick an algorithm or language | [Algorithm index](src/crypto/README.md) · [Language index](docs/guides/languages.md) |
| Build or integrate a package | [Build prerequisites](tools/build/README.md) · [Integration guide](docs/guides/integration.md) · [SHA-256 research SDKs](src/crypto/hash/sha256/sdk/README.md) |
| Verify, benchmark, or cite a result | [Reproducibility guide](docs/guides/reproducibility.md) · [Benchmarks](tools/benchmarks/README.md) · [Standards and literature registry](registry/README.md) |

The qualification index identifies the exact profile, implementation, and platform behind each result. Language entries include portable implementations and adapters to external providers. The policy designates ABC's packages as research artifacts, with zero profiles approved for production deployment. [Qualification index](docs/plan/README.md) · [Assurance policy](docs/security/trust-and-source-policy.md)

## Project links

[Documentation](docs/README.md) · [Project status](docs/status/README.md) · [Public issues](https://github.com/All-Basket-Cryptography/abc/issues) · [Contributing](.github/CONTRIBUTING.md) · [Code of conduct](.github/CODE_OF_CONDUCT.md) · [Private security reporting](.github/SECURITY.md) · [Citation](CITATION.cff) · [Apache-2.0 license](LICENSE) · [Third-party notices](NOTICE)
