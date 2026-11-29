"""Replay the AES-CCM and AES-192-GCM profiles across native language entry points."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys

from .extended import ROOT, record

SOURCE = "src/crypto/providers/aes-aead"
FIXTURE = f"{SOURCE}/vectors.txt"
PROFILES = {"aes128-ccm", "aes192-ccm", "aes256-ccm", "aes192-gcm"}
LANES = {
    "c": [sys.executable, "-B", f"{SOURCE}/c/check.py", "--language", "c", "--ubsan"],
    "cpp": [sys.executable, "-B", f"{SOURCE}/c/check.py", "--language", "cpp", "--ubsan"],
    "csharp": [sys.executable, "-B", f"{SOURCE}/csharp/check.py"],
    "go": ["go", "test", "-C", f"{SOURCE}/go", "-count=1", "-v", "."],
    "java": [sys.executable, "-B", f"{SOURCE}/java/check.py", "--language", "java"],
    "javascript": ["node", f"{SOURCE}/check-ecmascript.mjs", "javascript", FIXTURE],
    "kotlin": [sys.executable, "-B", f"{SOURCE}/java/check.py", "--language", "kotlin"],
    "python": [sys.executable, "-B", f"{SOURCE}/python/check.py", FIXTURE],
    "rust": ["cargo", "+1.92.0", "run", "--release", "--locked", "--offline", "--manifest-path",
             f"{SOURCE}/rust/Cargo.toml", "--bin", "abc-aes-aead-kat", "--", FIXTURE],
    "swift": ["swift", "run", "--package-path", f"{SOURCE}/swift", "--scratch-path", ".abc/swift-aes-aead",
              "--configuration", "release", "-Xswiftc", "-warnings-as-errors", "abc-aes-aead-kat", FIXTURE],
    "typescript": ["node", f"{SOURCE}/check-ecmascript.mjs", "typescript", FIXTURE],
}


def replay_fixture(description, fixture_path, profiles, available):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--languages", nargs="+", choices=available)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    fixture = (ROOT / fixture_path).read_bytes()
    digest = sha256(fixture).hexdigest()
    counts = Counter(line.split("|", 1)[0] for line in fixture.decode("ascii").splitlines()
                     if line and not line.startswith("#"))
    if counts.keys() != profiles:
        parser.error("Fixture coverage differs from the profile inventory")
    if args.inventory:
        print(json.dumps({"languages": sorted(available), "profiles": counts,
                          "cells": len(counts) * len(available)}, indent=2))
        return
    if not args.output or args.workers < 1:
        parser.error("Supply a new --output directory and positive --workers")
    output = args.output.resolve()
    output.mkdir(parents=True)
    lanes = tuple(dict.fromkeys(args.languages or [lane for lane in available if lane != "swift" or sys.platform == "darwin"]))
    git = ["git", "-C", str(ROOT)]
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    clean = not subprocess.check_output([*git, "status", "--porcelain"])
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        results = dict(executor.map(lambda lane: record(counts, lane, available[lane], output, digest), lanes))
    unchanged = (ROOT / fixture_path).read_bytes() == fixture
    passed = unchanged and all(result["status"] == "passed" for result in results.values())
    report = {"head": head, "working_tree_clean": clean, "platform": platform.platform(),
              "status": "passed" if passed else "failed",
              "fixture": {"sha256": digest, "counts": counts, "unchanged": unchanged},
              "languages": results}
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    raise SystemExit(0 if passed else 1)


def main():
    replay_fixture(__doc__, FIXTURE, PROFILES, LANES)


if __name__ == "__main__":
    main()
