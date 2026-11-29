# Continuous integration

[Architecture](README.md) · [Project home](../../README.md) · [Contributing](../../.github/CONTRIBUTING.md) · [Security policy](../../.github/SECURITY.md) · [Trust and source policy](../security/trust-and-source-policy.md)

Use the workflow matching the result you want to interpret. Check the exact commit, jobs that ran, trust domain, toolchain, and artifact digests before reusing a result.

| Workflow | Scope |
| --- | --- |
| [Pull request assurance](../../.github/workflows/pr-plan.yml) · [Reusable module checks](../../.github/workflows/module-check.yml) | Plan impacted work and verify receipts against the reviewed baseline. The aggregate check is `abc-required` for pull requests and merge queues, and `abc-main-baseline` for pushes to `main`. |
| [Main native and Lean assurance](../../.github/workflows/main-assurance.yml) | Run the Windows native fuzz jobs and the main Lean source replays. A manually dispatched branch run covers the jobs that ran for that execution. |
| [Rust-to-Lean probe](../../.github/workflows/formal-probe.yml) · [Source model workflows](../../.github/workflows) | Reproduce extraction, formal fixtures, and proof artifacts with pinned tools. The workflow and receipt identify each advisory result. |
| [ECMAScript byte views](../../.github/workflows/ecmascript-byte-views.yml) · [Swift provider checks](../../.github/workflows/openssl-profiles-independent-swift.yml) | Exercise selected language, provider and runtime combinations. [Qualification index](../plan/README.md) |
| [Swift research package](../../.github/workflows/swift-package.yml) | Build the SHA-256 package on macOS and test a separate SwiftPM consumer. |

## Pull request checks

Regular pull requests and merge queue checks run the planner from the event's base revision. The `abc-required` job checks the complete planned matrix and receipt set. Changes to protected assurance inputs follow the separately reviewed baseline procedure. Record the independent approval on the exact revision. [Trust and source policy](../security/trust-and-source-policy.md)

The **Rust-to-Lean research probe (advisory)** runs the SHA-256 Lean specification checks and the isolated positive and negative fixtures on a separate hosted runner. Its diagnostic artifacts remain in the untrusted PR domain. The required gate and production release evidence use their own defined evidence sources. [Research probe guide](../../tools/verification/probe/README.md)

## Main diagnostics

The main diagnostics and PR workers run the bounded-add and SHA-256 native
fuzz tasks on separate Windows x64 workers with pinned tools and lockfiles.
The native harness retains all corpus seeds without coverage instrumentation.
The pinned libFuzzer on Ubuntu asserted while choosing its first mutation of
this corpus. [Linux engine logs](https://github.com/All-Basket-Cryptography/abc/actions/runs/46119615418)

The main workflow invokes the Linux SHA-256 and Poly1305 Lean workflows. The SHA-256 workflow also includes source replays for SHA-512, Keccak, AES, AES-GCM, scrypt, HMAC, HKDF and PBKDF2. Use the job and its receipt for the exact source and model scope. [SHA-256 and composed proofs](../../.github/workflows/sha256-model.yml) · [Poly1305 source proof](../../.github/workflows/poly1305-model.yml)

## Local replay

Run commands from the repository root. For tasks in the module graph, use the recorded target and tool requirements to select a Windows, macOS or Linux host. Load the [Windows environment](../../tools/build/README.md#windows-local-storage) before running the commands in PowerShell. [Research reproducibility](../guides/reproducibility.md)

```sh
python -B -m tools.abc_cli plan --head HEAD --output .abc/plan.json
python -B -m tools.abc_cli run --plan .abc/plan.json \
  --target sha256:differential-fuzz --output .abc/sha256-diagnostics
```

Run the local bootstrap fixtures and the reviewed-baseline gate fixture from
the repository root.

```sh
python -B -m unittest discover -s tools/tests -p 'test_abc_ci_bootstrap.py' -v
python -B -m unittest discover -s tools/tests -p 'test_abc_graph.py' -k ci_cli -v
```

To rehearse the actual baseline in a clean checkout, pass its full commit
ID for both revision arguments. The command verifies the same receipt closure
and returns `advisory-passed`. The repository's independent review establishes trust.

```sh
revision=$(git rev-parse HEAD)
python -B -m tools.verification.abc_ci baseline-smoke --repo . \
  --base "$revision" --head "$revision" --directory .abc/baseline-smoke
```

## Initial pull request

The first pull request started from a base commit without ABC's assurance engine. The **Initial candidate fixtures (advisory)** job runs strict registry validation, standalone fixtures, and a rehearsal of planning, execution and receipt aggregation at the exact candidate revision. It uses a hosted, read-only pull request job without persisted checkout credentials. Its plan and receipts remain in the untrusted PR domain under `abc-bootstrap-rehearsal`. The separate `abc-required` check reports that the initial base awaits independent review, including when the rehearsal succeeds.

## First baseline

1. Review the exact first PR head. The review covers the workflow pins, planner, runner, verifier, policy, schemas, task manifests, and candidate or hosted proof evidence used for the initial baseline. Record approval from a reviewer independent of the author on that revision.
2. The repository owner incorporates the independently reviewed revision into `main` and establishes the first trust anchor. Later changes to assurance inputs require independent review as well.
3. Check the `abc-main-baseline` run on the resulting commit. The runner uses that commit as both base and head, runs the required metadata tasks, and verifies their receipts. Pull requests use the separately named `abc-required` gate.
