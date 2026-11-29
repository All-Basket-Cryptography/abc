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

Run `python -m tools.abc_cli registry validate --strict` after editing records. Cite the actual primary publication for a literature claim, and use the record to find the source revision, link, section or related evidence.

登錄資料依算法、標準、實作和證據分層。新增資料時請驗證 canonical ID、版本、出處與相互參照。
