# Native portfolio replay

[Compatibility tools](../README.md) · [Build setup](../../build/README.md)

Select the portfolio that contains the profiles you want to verify. Each guide lists the languages, prerequisites, commands, and evidence for that replay.

| Profiles | Replay guide |
| --- | --- |
| Original 20 profiles | [Qualification matrix and standards](../../../docs/plan/multi-language-qualification.md) |
| Extended 20 profiles | [Extended replay](../../../docs/plan/extended-qualification.md) |
| AES-192-GCM and AES-128/192/256-CCM | [AES AEAD replay](../../../docs/plan/aes-aead-qualification.md#runtime-replay) |
| XChaCha20 and XChaCha20-Poly1305 | [XChaCha replay](../../../docs/plan/xchacha-qualification.md#runtime-replay) |

## Original portfolio

The original inventory covers 20 profiles across 11 languages. The runner uses the module graph to find the declared non-Rust test commands and runs the Rust crates in release mode. Test commands determine pass or fail through their exit status. Missing executables and timeouts fail the affected check. Source and log digests are recorded for optional evidence review.

Run the module from the repository root with Python 3.11 or later. Select
lanes whose native compilers and locked providers are available on the
host. Each leaf's README documents its tool version, platform and
third-party prerequisites. For a host with separately cached provider
crates, `ABC_PORTFOLIO_PQ_CARGO_HOME` selects their Cargo cache. Set
`ABC_PORTFOLIO_ECDSA_GO_TOOLCHAIN` if a dedicated Go version is needed for
the P-256 leaf.

```sh
python -B -m tools.compatibility.portfolio.replay --inventory
python -B -m tools.compatibility.portfolio.replay --languages rust javascript typescript --workers 3 --output .abc/portfolio-local
python -B -m tools.compatibility.portfolio.replay --verify .abc/portfolio-local
python -B -m tools.compatibility.portfolio.replay --languages swift --output .abc/portfolio-swift
```

Keep the `result.json` and command logs together. The optional `--verify` mode checks the
complete inventory for each reported language, matches the declared
commands and source/build digests, and rejects missing or changed logs.
The receipt describes advisory execution and carries no authenticated
attestation. The release verifier has its own tool, artifact, trust-domain
and review checks.

## Native C post-quantum supplement

The C matrix's ML-KEM-768 and ML-DSA-65 gate commands check fixtures.
The supplement also builds and executes both C implementations. On
Windows x64, make Python 3.11 or later, Git, CMake, Ninja, `clang-cl` with
the Windows SDK, and OpenSSL 3.5.4 available. The recipe builds AWS-LC once
from the pinned `aws-lc-sys-0.44.0.crate` archive and links both checks to the
same static library. The ML-KEM check loads independent OpenSSL `libcrypto`
and the ML-DSA check runs independent OpenSSL CLI commands.
[C ML-KEM-768 builder and checks](../../../src/crypto/agreement/ml-kem-768/impl/c/README.md) · [C ML-DSA-65 checker](../../../src/crypto/signature/ml-dsa-65/impl/c/check.py)

```sh
python -B -m tools.compatibility.portfolio.native_pq --output .abc/portfolio-native-pq
python -B -m tools.compatibility.portfolio.native_pq --verify .abc/portfolio-native-pq
```

The default archive is selected by its SHA-256 from the Cargo registry
cache. Use `--archive` for a local copy and `--cmake`, `--ninja` or
`--compiler` to select the build tools. `--openssl` selects the CLI and
`--openssl-crypto` can specify its `libcrypto-3-x64.dll` explicitly. Supply
`--upstream` to check the two original NIST ML-KEM projections together
with the repository fixtures. The build and test commands run offline.

The native checks determine the replay result. The output directory keeps separate leaf reports and an aggregate receipt
with their digests. The receipt records the AWS-LC source archive and
compiled library hashes, OpenSSL CLI and library fingerprints, the test
binary digests, and the worktree files used. `--verify` checks the current
checkout's input hashes, the AWS-LC pin and the leaf-report bindings.
The recorded Windows run passed eight ML-KEM ACVP cases, the RFC 9935 key
check, four randomized API round trips, eight OpenSSL interop cases and
eight implicit rejection cases. It also passed four ML-DSA ACVP cases and
twelve OpenSSL differential checks.
[Windows x64 supplement receipt](receipts/native-pq-windows-x64/result.json)
