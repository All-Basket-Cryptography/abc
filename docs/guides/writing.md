# Documentation conventions

[Documentation](../README.md) · [Contributing](../../.github/CONTRIBUTING.md) · [Translations](../i18n/README.md)

## Where to write

| Location | What belongs there |
| --- | --- |
| [Project README](../../README.md) | A short description, a working first example, supported scope, and entry points for users and contributors. |
| [Documentation](../README.md) | Tutorials and how-to guides, integration advice, architecture decisions, governance, and evidence reports. Use titles that tell readers what they can find or do. |
| [Algorithm](../../src/crypto/README.md) | The primitive or profile, wire parameters, appropriate uses, constraints, primary references, and links to implementations, proof and performance evidence. |
| Implementation and SDK | The exact API or import, provider and toolchain, supported targets, a runnable build or test command, and relevant portability or assurance limits. Put shared algorithm explanations in the algorithm guide. |
| Specification and proof | The statement checked, assumptions, source and model relationship, exact toolchain, reproduction steps, and the scope of the result. |
| [Registry](../../registry/README.md) and [status records](../status/README.md) | Stable identifiers and structured evidence. Link to the recorded measurement, artifact or run when citing a result. |

## How to write

- Lead with the question the page answers. Put first-use commands and prerequisites in the same section. Keep navigation indexes short and delegate detailed procedures to the page that owns them.
- Keep the repository landing page at `README.md`. GitHub gives a `.github/README.md` precedence, so the CI guide lives under [architecture](../architecture/ci.md). [GitHub README locations](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes#about-readmes)
- Use English for maintained technical pages. Add localized entry points under `docs/i18n/<language-tag>/` using [BCP 47](https://www.rfc-editor.org/rfc/rfc5646.html) codes. The locale index records the scope of translations. Keep quotations, publication titles, and archived source documents in their original language.
- Use repository-relative links for local content. Give links descriptive labels, and link to the exact section of a specification, implementation guide, or verification report when practical.
- Distinguish published specifications, runtime test results, formal proofs, and benchmark measurements. Record the implementation, target, and revision behind a result. Avoid describing a provider, package, or performance guarantee more broadly than the evidence supports.
- Keep a single source of truth. Update affected links and locale summaries when a change alters navigation or supported scope, and preserve enough historical context to reproduce archived evidence.

## References

- Project onboarding and navigation. [Linux README](https://github.com/torvalds/linux/blob/master/README) · [GitHub README guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes)
- Technical writing and task-focused guides. [Docker documentation style guide](https://github.com/docker/docs/blob/main/STYLE.md)
- Algorithm coverage, library entry points, and supported scope. [RustCrypto Hashes](https://github.com/RustCrypto/hashes) · [OpenSSL](https://github.com/openssl/openssl)
