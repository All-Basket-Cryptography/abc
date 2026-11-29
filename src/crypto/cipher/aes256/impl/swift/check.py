"""Build separate Swift AES consumers and compare with NIST and OpenSSL vectors."""

import argparse
import json
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
CRYPTO = HERE.parents[3]
REFERENCE = HERE.parent / "java/check.py"
PROFILES = {
    "aes256": ("cipher/aes256", "Aes256"),
    "aes256-gcm": ("aead/aes256-gcm", "Aes256Gcm"),
}


def run(*command):
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=120)
    if result.returncode:
        raise RuntimeError(f"{command[0]} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout.strip()


def check(swift, selected, benchmark):
    version = run(swift, "--version")
    oracle = runpy.run_path(str(REFERENCE))["reference"]
    tested = list(PROFILES) if selected == "all" else [selected]
    results = {}
    with TemporaryDirectory(prefix="abc-swift-aes-consumer-") as directory:
        work = Path(directory)
        for profile in tested:
            path, name = PROFILES[profile]
            leaf = CRYPTO / path / "impl/swift"
            target = f"Abc{name}Swift"
            package = leaf / target
            consumer = work / f"{profile}-consumer"
            sources = consumer / "Sources/Consumer"
            sources.mkdir(parents=True)
            test = leaf / "tests/main.swift"
            shutil.copy2(test, sources)
            shutil.copy2(HERE / "tests/Support.swift", sources)
            (consumer / "Package.swift").write_text(f"""// swift-tools-version: 6.1
import PackageDescription
let package = Package(
    name: "Consumer",
    platforms: [.macOS(.v13)],
    dependencies: [.package(path: {json.dumps(package.as_posix())})],
    targets: [.executableTarget(name: "Consumer", dependencies: [
        .product(name: "{target}", package: "{target.lower()}"),
    ])]
)
""", encoding="utf-8")

            expected = oracle(profile)
            fixture = work / f"{profile}.txt"
            fixture.write_text("\n".join(expected["output"]) + "\n", encoding="utf-8")
            scratch = work / f"{profile}-scratch"
            command = (swift, "run", "--package-path", str(consumer), "--scratch-path", str(scratch),
                       "--configuration", "release", "Consumer")
            observed = dict(line.split("=", 1) for line in run(*command, str(fixture)).splitlines() if "=" in line)
            result = {"known_answers": 2, "openssl_cases": len(expected["output"]) - 2, **observed,
                      "oracle": {key: expected[key] for key in ("node", "openssl")}}
            if benchmark:
                timings = dict(line.split("=", 1) for line in run(*command, "--benchmark").splitlines())
                result["benchmark"] = {key: float(value) if key.endswith("_ns") else int(value)
                                       for key, value in timings.items()}
                result["benchmark"]["payload_bytes"] = 4096 if profile == "aes256-gcm" else 16
                result["benchmark"]["aad_bytes"] = 16 if profile == "aes256-gcm" else 0
            results[profile] = result

    return {"status": "passed", "toolchain": version, "platform": platform.platform(),
            "machine": platform.machine(), "results": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=[*PROFILES, "all"])
    parser.add_argument("--swift", default="swift")
    parser.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    print(json.dumps(check(args.swift, args.profile, args.benchmark), indent=2))


if __name__ == "__main__":
    main()
