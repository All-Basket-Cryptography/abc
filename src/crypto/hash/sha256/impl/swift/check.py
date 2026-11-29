"""Run the independent SHA-256 SwiftPM suite with Apple Swift 6.1.2 on macOS."""

import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent


def check(output):
    compiler = subprocess.check_output(["swift", "--version"], stderr=subprocess.STDOUT,
                                       text=True, timeout=15).strip()

    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="abc-sha256-swift-build-") as build:
        command = ["swift", "test", "--package-path", str(HERE), "--scratch-path", build,
                   "--configuration", "release"]
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=180)
    log = result.stdout
    (output / "swift-test.log").write_text(log, encoding="utf-8")
    print(log, end="")
    result.check_returncode()
    counts = {name: int(value) for name, value in re.findall(
        r"^(known_answers|one_shot_comparisons|streaming_snapshots)=(\d+)$", log, re.MULTILINE
    )}

    report = {
        "status": "passed",
        "toolchain": compiler,
        "configuration": "release",
        "target_os": platform.mac_ver()[0],
        "oracle": "Apple CryptoKit SHA256",
        "checks": counts | {"range_and_value_state": "passed"},
    }
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="retain the logs and check report")
    options = parser.parse_args()
    if options.output:
        report = check(options.output.resolve())
    else:
        with TemporaryDirectory(prefix="abc-sha256-swift-check-") as output:
            report = check(Path(output))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
