# Build setup

[Tools](../README.md) · [Language index](../../docs/guides/languages.md)

Run commands from the repository root with Git and Python 3.12 or newer. On Windows, load the [PowerShell environment](#windows-local-storage) before running any build, package, or verification command.

## Prerequisites

| Task | Additional tools |
| --- | --- |
| Portable Rust cores and selected bindings | The [shared Cargo workspace](rust/README.md) uses Rust 1.92.0. Some provider-backed implementations use their own pinned workspace. |
| Native builds and fuzzing on Windows | Use an x64 Visual Studio developer environment for tasks that require the MSVC toolchain. |
| Windows JNI consumer | Set `ABC_JAVA_HOME` to JDK 17. |
| SHA-256 npm WASM package | Install Node.js, npm and the Rust `wasm32-unknown-unknown` target. |

Use the [language index](../../docs/guides/languages.md) or the [research package guide](../release/README.md) for the exact toolchain, dependencies, and provider of your target. The CLI reports available tools, validates canonical records, and can build a dependency graph for the current worktree.

```sh
python -m tools.abc_cli doctor --json
python -m tools.abc_cli registry validate --strict
python -m tools.abc_cli graph build --revision WORKTREE
```

## Windows local storage

Load the PowerShell settings before launching ABC tools. On the shared ABC
workspace, worktrees use `F:\project\abc\.abc` for local data. A standalone
checkout uses its own `.abc` directory. Use `-DataRoot` with an absolute drive
path to select a different project data directory.

```powershell
. .\tools\build\abc-env.ps1
python -B -m tools.abc_cli registry validate --strict 2>&1 |
  Tee-Object -FilePath (Join-Path $env:ABC_LOG_DIR 'registry.log')
python -B -m tools.abc_cli docs build --output (Join-Path $env:ABC_ARTIFACT_DIR 'explorer')
gh run download RUN_ID --dir (Join-Path $env:ABC_ARTIFACT_DIR 'RUN_ID')
```

The session routes Windows temporary files, Cargo and Rustup, Go, npm and pip,
NuGet and .NET, Gradle and Java temporary files, Lean state, and reusable fuzz
builds to the selected drive. The local ABC verifier forwards and fingerprints these settings. A fresh
Rustup directory needs the toolchain and targets required by the selected leaf.
Installed executables and credentials can be used from their existing paths.
GitHub Actions retains hosted artifacts on GitHub. The download command places
the local copy in the ABC archive.
[Cargo settings](https://doc.rust-lang.org/cargo/reference/environment-variables.html) ·
[npm settings](https://docs.npmjs.com/cli/v11/using-npm/config/) ·
[NuGet directories](https://learn.microsoft.com/en-us/nuget/consume-packages/managing-the-global-packages-and-cache-folders) ·
[GitHub artifact download](https://cli.github.com/manual/gh_run_download)
