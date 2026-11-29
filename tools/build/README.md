# Build setup

[Tools](../README.md) · [Language index](../../docs/guides/languages.md)

Run commands from the repository root with Git and Python 3.12 or newer. `python -m tools.abc_cli doctor --json` reports available tools. The [shared Cargo workspace](rust/README.md) uses Rust 1.92.0 for portable core and selected binding builds. Some dependency-backed leaves pin a separate Cargo workspace under their implementation directory. Follow each leaf's README for native compiler or provider requirements.

On Windows, use an x64 Visual Studio developer environment for native fuzzing and benchmarks that need the MSVC toolchain. Set `ABC_JAVA_HOME` to JDK 17 for the Windows JNI consumer. The npm SHA-256 WASM package also requires Node, npm and Rust's `wasm32-unknown-unknown` target. Select the [target-specific research package](../release/README.md) to find its prerequisites.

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
NuGet and .NET, Gradle and Java temporary files, and Lean state to the selected
drive. The local ABC verifier forwards and fingerprints these settings. A fresh
Rustup directory needs the toolchain and targets required by the selected leaf.
Installed executables and credentials can be used from their existing paths.
GitHub Actions retains hosted artifacts on GitHub. The download command places
the local copy in the ABC archive.
[Cargo settings](https://doc.rust-lang.org/cargo/reference/environment-variables.html) ·
[npm settings](https://docs.npmjs.com/cli/v11/using-npm/config/) ·
[NuGet directories](https://learn.microsoft.com/en-us/nuget/consume-packages/managing-the-global-packages-and-cache-folders) ·
[GitHub artifact download](https://cli.github.com/manual/gh_run_download)

在 Windows 開始 ABC 工作前請先載入上面的 PowerShell 設定。共用工作區的
快取及暫存留在 F 槽，命令日誌和下載成品依 `ABC_LOG_DIR` 與
`ABC_ARTIFACT_DIR` 收到同一份專案資料目錄。

建置時請依各 leaf 列出的平台與工具版本操作。Windows 原生工具和 Java JNI 有各自的環境條件。
