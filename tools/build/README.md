# Build setup

[Tools](../README.md) · [Language index](../../docs/guides/languages.md)

Run commands from the repository root with Git and Python 3.12 or newer. `python -m tools.abc_cli doctor --json` reports available tools. The [shared Cargo workspace](rust/README.md) uses Rust 1.92.0 for portable core and selected binding builds. Some dependency-backed leaves pin a separate Cargo workspace under their implementation directory. Follow each leaf's README for native compiler or provider requirements.

On Windows, use an x64 Visual Studio developer environment for native fuzzing and benchmarks that need the MSVC toolchain. Set `ABC_JAVA_HOME` to JDK 17 for the Windows JNI consumer. The npm SHA-256 WASM package also requires Node, npm and Rust's `wasm32-unknown-unknown` target. Select the [target-specific research package](../release/README.md) to find its prerequisites.

```sh
python -m tools.abc_cli doctor --json
python -m tools.abc_cli registry validate --strict
python -m tools.abc_cli graph build --revision WORKTREE
```

建置時請依各 leaf 列出的平台與工具版本操作。Windows 原生工具和 Java JNI 有各自的環境條件。
