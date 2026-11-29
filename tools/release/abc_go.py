"""Assemble and check the Windows amd64 Go research distribution."""

import os
from pathlib import Path
import platform
import shutil
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from tools.release.abc_package import RUST_CHANNEL, RUST_MANIFEST, _metadata, _run


ARTIFACT = "abc-go-0.1.0-windows-amd64.zip"
FILES = {"sdk/go.mod", "sdk/README.md", "sdk/sha256_windows.go", "sdk/native/abc_crypto.dll"}


def _require_windows():
    if os.name != "nt" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise ValueError("The Go research distribution targets Windows amd64")


def package_go(repo, directory):
    _require_windows()
    _run(["cargo", f"+{RUST_CHANNEL}", "build", "--manifest-path", RUST_MANIFEST, "--target-dir", "target",
          "--locked", "--offline", "-p", "abc-c-ffi", "--release"], repo)
    directory.mkdir(parents=True, exist_ok=True)
    artifact = directory / ARTIFACT
    with ZipFile(artifact, "w", compression=ZIP_DEFLATED) as distribution:
        for name in sorted(FILES):
            if name.endswith(".dll"):
                source = repo / "target/release/abc_crypto.dll"
            else:
                source = repo / "src/crypto/hash/sha256/sdk/go" / Path(name).name
            distribution.writestr(ZipInfo(name), source.read_bytes(), compress_type=ZIP_DEFLATED)
    return {"profile": "research", "sdk": "go", **_metadata(artifact.resolve())}


def check_go(repo, artifact):
    _require_windows()
    with TemporaryDirectory(prefix="abc-go-consumer-") as location:
        project = Path(location) / "consumer"
        project.mkdir()
        shutil.copyfile(repo / "tools/compatibility/consumers/go/go.mod.in", project / "go.mod")
        shutil.copyfile(repo / "tools/compatibility/consumers/go/main.go", project / "main.go")
        with ZipFile(artifact) as distribution:
            # Import only the SDK files used by the consumer. Additional archive entries cannot replace the test.
            for name in ("sdk/go.mod", "sdk/sha256_windows.go", "sdk/native/abc_crypto.dll"):
                path = project / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(distribution.read(name))
        env = {**os.environ, "CGO_ENABLED": "0", "GOWORK": "off", "GOENV": "off", "GOTOOLCHAIN": "local",
               "GOPROXY": "off", "GOSUMDB": "off", "GOCACHE": str(Path(location) / "cache")}
        _run(["go", "run", ".", str(project / "sdk/native/abc_crypto.dll")], project, env=env)
    return {"profile": "research", "sdk": "go", **_metadata(artifact.resolve()), "checks": {"go": "passed"}}
