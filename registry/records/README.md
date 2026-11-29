# Registry records

[Registry](../README.md) · [Schemas](../schemas/README.md)

Records describe different parts of the cryptographic catalog. Use the directory and canonical record ID to resolve the references.

| Record types | Purpose |
| --- | --- |
| [Algorithms](algorithm), [families](family), [aliases](alias), and [parameters](parameter) | Algorithm identities, naming, families, and particular parameter profiles. |
| [Constructions](construction) and [protocols](protocol) | Relationships and applications across primitives. |
| [Literature](literature), [standards](standard), and [specifications](specification) | Primary publications, editions, document identifiers, and qualification targets. |
| [Implementations](implementation), [bindings](binding), and [build targets](build-target) | Exact source lineages, SDKs, and target/feature choices. |
| [Evidence requests](evidence-request), [results](evidence-result), and [findings](finding) | Checked scopes, result records, and observed issues. |

When adding or editing a record, check its canonical ID, version, provenance, and typed references. Cite the primary publication for a literature claim. Use the record to find the revision, section, or evidence behind an implementation claim. Run `python -m tools.abc_cli registry validate --strict` from the repository root.
