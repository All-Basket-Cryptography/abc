"""Replay the extended crypto portfolio separately from the original matrix."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
EXT = "src/internal/providers/extended"
FIXTURE = f"{EXT}/vectors.txt"
LANES = {
    "c": [sys.executable, "-B", f"{EXT}/c/check.py", "--language", "c"],
    "cpp": [sys.executable, "-B", f"{EXT}/c/check.py", "--language", "cpp"],
    "csharp": [sys.executable, "-B", f"{EXT}/csharp/check.py"],
    "go": ["go", "test", "-C", "src/crypto", "-count=1", "-v",
           "../../tools/compatibility/portfolio/go/extended_test.go"],
    "java": [sys.executable, "-B", f"{EXT}/java/check.py", "--language", "java"],
    "javascript": ["node", f"{EXT}/check-ecmascript.mjs", "javascript", FIXTURE],
    "kotlin": [sys.executable, "-B", f"{EXT}/java/check.py", "--language", "kotlin"],
    "python": [sys.executable, "-B", f"{EXT}/python/check.py", FIXTURE],
    "rust": ["cargo", "+1.92.0", "run", "--release", "--locked", "--offline", "--manifest-path",
             f"{EXT}/rust/Cargo.toml", "-p", "abc-extended-vectors", "--bin", "abc-extended-kat", "--", FIXTURE],
    "swift": ["swift", "run", "--package-path", "tools/compatibility/portfolio/swift", "--scratch-path", ".abc/swift-extended",
              "--configuration", "release",
              "abc-extended-kat", FIXTURE],
    "typescript": ["node", f"{EXT}/check-ecmascript.mjs", "typescript", FIXTURE],
}


def record(lane, command, output):
    env = dict(os.environ)
    env.pop("ABC_EXTENDED_PROFILE", None)
    env.pop("ABC_EXTENDED_FIXTURE", None)
    env.pop("ABC_AES_AEAD_FIXTURE", None)
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=360, check=False)
        raw = result.stdout
        exit_code = result.returncode
    except (OSError, subprocess.TimeoutExpired) as error:
        raw = ((getattr(error, "stdout", None) or b"") + b"\n" + str(error).encode())
        exit_code = None
    log = output / f"{lane}.log"
    log.write_bytes(raw)
    status = "passed" if exit_code == 0 else "failed"
    print(f"{lane}: {status} ({log})", flush=True)
    return lane, {"status": status, "exit": exit_code, "log": log.name}


def replay_fixture(description, fixture_path, available):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--languages", nargs="+", choices=available)
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--workers", type=int, default=3)
    options = parser.parse_args()
    fixture = (ROOT / fixture_path).read_bytes()
    counts = Counter(line.split("|", 1)[0] for line in fixture.decode("ascii").splitlines()
                     if line and not line.startswith("#"))
    if options.inventory:
        print(json.dumps({"languages": sorted(available), "profiles": counts,
                          "cells": len(counts) * len(available)}, indent=2))
        return
    if options.output is None or options.workers < 1:
        parser.error("Supply a fresh --output directory and a positive worker count")
    options.output.mkdir(parents=True)
    lanes = tuple(dict.fromkeys(options.languages or [
        lane for lane in available if lane != "swift" or sys.platform == "darwin"
    ]))
    with ThreadPoolExecutor(max_workers=options.workers) as executor:
        reports = dict(executor.map(lambda lane: record(lane, available[lane], options.output), lanes))
    passed = all(result["status"] == "passed" for result in reports.values())
    result = {
        "status": "passed" if passed else "failed",
        "platform": platform.platform(),
        "fixture": {"sha256": sha256(fixture).hexdigest(), "counts": counts},
        "languages": reports,
    }
    (options.output / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    raise SystemExit(0 if passed else 1)


def main():
    replay_fixture(__doc__, FIXTURE, LANES)


if __name__ == "__main__":
    main()
