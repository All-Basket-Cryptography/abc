# Licensing and attribution

[Governance](README.md) · [Project home](../../README.md)

ABC first-party source code, original documentation, and project-authored configuration are offered under **Apache License, Version 2.0**. This adopts Apache-2.0 for first-party work in place of the proposal recorded in the master plan. Use the authoritative English [license text](../../LICENSE) and preserve the project [NOTICE](../../NOTICE) where applicable. The SPDX identifier is `Apache-2.0`. [Apache Software Foundation guidance](https://www.apache.org/legal/apply-license.html)

| Material | Where to find applicable terms and attribution |
| --- | --- |
| First-party ABC source and files | [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE). A file with identified third-party content retains that content's original terms. |
| HACL* and CPython C snapshot | [HACL* license](../../src/crypto/hash/sha256/impl/c/upstream/LICENSE-HACL), [CPython license](../../src/crypto/hash/sha256/impl/c/upstream/LICENSE-CPython), and [pinned revisions and hashes](../../src/crypto/hash/sha256/impl/c/upstream/source.json). |
| Build-time and runtime dependencies | Check the relevant lockfile, provider README, upstream terms, and artifact SBOM or package notices where available. A bundled dependency and a separately installed dependency can have different distribution obligations. |
| Standards, papers, and external test vectors | Refer to the cited publisher and vector provenance. Permission to read a source and permission to redistribute its content are separate. Record the governing edition and applicable terms for any material bundled with ABC. |

When preparing a source or binary distribution, review the exact artifact, dependency closure, and any imported vectors. Carry the applicable license texts and notices into the artifact or its accompanying distribution materials. Preserve third-party credit, redistribution terms, and required modification notices. Validate the packaged bytes and their accompanying records at release time. Historical packages, hashes, and their provenance describe the artifacts that were actually built. See the [release tooling](../../tools/release/README.md) and [source policy](../security/trust-and-source-policy.md).

The existing research package builders predate this adoption. Check and supplement the licenses and notices for each new distribution, including standalone archives and language packages.
