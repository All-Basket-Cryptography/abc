# Source guide

[Project home](../README.md) · [Documentation](../docs/README.md) · [Translations](../docs/i18n/README.md)

| Directory | What to look for |
| --- | --- |
| [`crypto/`](crypto/README.md) | Algorithms by family, with API entry points and SDKs under each algorithm. |
| [`internal/`](internal/README.md) | Input handling, provider interfaces, and the shared implementations that support public APIs. |
| [`lean/`](lean/README.md) | Shared Lean definitions and specification replay commands. |
| [`support/`](support/README.md) | Reusable cryptographic utilities shared by algorithm implementations. |

An algorithm page explains its use and parameters. Its implementation index
links to each language's source, prerequisites, and conformance tests. The
specification identifies which properties the verification covers.
[Language index](../docs/guides/languages.md) · [Assurance policy](../docs/security/trust-and-source-policy.md)

Standalone demonstrations of how applications compose cryptographic
primitives live in [research examples](../tools/examples/README.md).
