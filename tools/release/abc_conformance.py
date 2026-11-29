"""Test the Windows research packages in clean consumers across seven SDKs."""

from contextlib import redirect_stdout
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from tools.release.abc_go import _require_windows, check_go, package_go
from tools.release.abc_java import check_java, package_java
from tools.release.abc_package import _metadata, _run, consumer_test, package
from tools.verification.abc_runner import _write_json


def check_all(repo, directory, browser=None):
    _require_windows()
    from src.crypto.hash.sha256.sdk.c.package import consumer as native_consumer
    from src.crypto.hash.sha256.sdk.python.wheel import test_distribution, write_sdist, write_wheel

    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    results = []
    for sdk in ("rust", "npm"):
        artifact = package(repo, sdk, directory)
        results.append(consumer_test(repo, sdk, Path(artifact["file"]), browser if sdk == "npm" else None))

    _run([sys.executable, "src/crypto/hash/sha256/sdk/c/package.py", "--sdk", "cpp", "--output", str(directory)], repo)
    c_package = directory / "abc-c-0.1.0-x86_64-pc-windows-msvc.zip"
    cpp_package = directory / "abc-cpp-0.1.0-x86_64-pc-windows-msvc.zip"
    for sdk, package_path, components in (("c", c_package, [c_package]), ("cpp", cpp_package, [c_package, cpp_package])):
        with TemporaryDirectory(prefix=f"abc-{sdk}-consumer-") as stage:
            with redirect_stdout(sys.stderr):
                native_consumer(Path(stage), sdk, components)
        results.append({"sdk": sdk, **_metadata(package_path), "checks": {sdk: "passed"}})

    go = package_go(repo, directory)
    results.append(check_go(repo, Path(go["file"])))
    java = package_java(repo, directory)
    results.append(check_java(repo, Path(java["file"])))
    with redirect_stdout(sys.stderr):
        wheel_path = write_wheel(directory)
        test_distribution(wheel_path)
        test_distribution(write_sdist(directory))
    results.append({"sdk": "python", **_metadata(wheel_path), "checks": {"python": "passed"}})

    artifacts = [{**_metadata(path), "file": path.name} for path in sorted(directory.iterdir()) if path.is_file()]
    report = {"schema_version": 1, "profile": "research", "target": "windows-amd64", "common_vector": "nist-sha256-abc",
              "browser": "passed" if browser else "not_run", "prior_release_compatibility": "no_previous_release",
              "consumers": [{**entry, "file": Path(entry["file"]).name} for entry in results], "artifacts": artifacts}
    _write_json(directory / "conformance.json", report)
    return report
