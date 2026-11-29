# Cryptographic registry

[Project home](../README.md) · [Catalog overview](../docs/catalog/README.md) · [Algorithm guides](../src/crypto/README.md)

The registry provides stable identifiers and provenance for specifications, algorithms, implementations, and verification results. Use the record's cited edition and section for a literature claim, and the exact revision, target and scope for an implementation or evidence claim.

| Location | Contents |
| --- | --- |
| [Records](records/README.md) | Canonical identities and typed references to primary sources, source revisions and scoped evidence. |
| [Schemas](schemas/README.md) | Versioned field, reference and module contracts. |
| [Assurance policy](policy/README.md) | Machine-readable rules for trusted evidence, release gates and production profiles. |

## Interpreting a record

The taxonomy spans historical, standardized and experimental subjects, including constructions, protocols and parameter profiles with their own identifiers. Coverage varies across categories. Entries contain bibliographic metadata and ABC descriptions, with links to the source document or code.

The `indexed` and `archived` states describe catalog coverage. For implementation and maintenance status, follow the implementation record. For proof or test claims, follow the linked evidence result and read its scope. Release approval is recorded separately under the applicable assurance policy.

For example, the Go standard-library, OpenSSL C and RustCrypto SHA-256 source records identify their upstream release, implementation language, license, and source digest scope. The HACL* record identifies the source used for the native C pilot.

## Validating a change

Keep one canonical record per `.json` file in the JSON-compatible subset of YAML 1.2. Give built artifacts and verification results separate records with the scope of their supporting evidence. Run the strict validator from the repository root. [Catalog tools](../tools/catalog/README.md)

```sh
python -m tools.abc_cli registry validate --strict
```
