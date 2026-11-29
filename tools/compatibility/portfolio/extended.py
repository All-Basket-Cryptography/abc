"""Replay the extended crypto portfolio separately from the original matrix."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
EXT = "src/crypto/providers/extended"
FIXTURE = f"{EXT}/vectors.txt"
LANES = {
    "c": [sys.executable, "-B", f"{EXT}/c/check.py", "--language", "c"],
    "cpp": [sys.executable, "-B", f"{EXT}/c/check.py", "--language", "cpp"],
    "csharp": [sys.executable, "-B", f"{EXT}/csharp/check.py"],
    "go": ["go", "test", "-C", f"{EXT}/go", "-count=1", "-v", "."],
    "java": [sys.executable, "-B", f"{EXT}/java/check.py", "--language", "java"],
    "javascript": ["node", f"{EXT}/check-ecmascript.mjs", "javascript", FIXTURE],
    "kotlin": [sys.executable, "-B", f"{EXT}/java/check.py", "--language", "kotlin"],
    "python": [sys.executable, "-B", f"{EXT}/python/check.py", FIXTURE],
    "rust": ["cargo", "+1.92.0", "run", "--release", "--locked", "--offline", "--manifest-path",
             f"{EXT}/rust/Cargo.toml", "--bin", "abc-extended-kat", "--", FIXTURE],
    "swift": ["swift", "run", "--package-path", f"{EXT}/swift", "--configuration", "release",
              "-Xswiftc", "-warnings-as-errors", "abc-extended-kat", FIXTURE],
    "typescript": ["node", f"{EXT}/check-ecmascript.mjs", "typescript", FIXTURE],
}
COVERAGE = {"aes128", "aes128-gcm", "aes192", "blake2s", "hkdf-sha384", "hkdf-sha512",
            "hmac-sha3-256", "hmac-sha3-512", "hmac-sha384", "hmac-sha512", "pbkdf2-hmac-sha384",
            "pbkdf2-hmac-sha512", "sha224", "sha384", "sha3-224", "sha3-384", "sha3-512",
            "sha512-224", "sha512-256", "shake128"}
MANAGED = {"csharp", "java", "kotlin"}
WITH_BREAKDOWN = {"c", "cpp", "go"}


def record(counts, lane, command, output, fixture_hash):
    env = dict(os.environ)
    env.pop("ABC_EXTENDED_PROFILE", None)
    env.pop("ABC_EXTENDED_FIXTURE", None)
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
    text = raw.decode("utf-8", errors="replace")
    passed = False
    if exit_code == 0:
        try:
            if lane in MANAGED:
                report = json.loads(text.splitlines()[-1])
                passed = (report.get("status") == "passed" and report["vectors"] == counts.total()
                          and report["fixture_sha256"] == fixture_hash)
            elif lane in WITH_BREAKDOWN:
                breakdown = Counter({profile: int(n) for profile, n in
                                     re.findall(r"(?m)([a-z0-9-]+): (\d+)\s*$", text)
                                     if profile in counts})
                passed = breakdown == counts
            else:
                passed = bool(re.search(rf"\bpassed {counts.total()} vectors\b", text))
        except (IndexError, KeyError, ValueError):
            passed = False
    print(f"{lane}: {'passed' if passed else 'failed'} ({log})", flush=True)
    return lane, {"status": "passed" if passed else "failed", "exit": exit_code,
                  "vectors": counts.total() if passed else 0, "log": log.name, "log_sha256": sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--languages", nargs="+", choices=LANES)
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--workers", type=int, default=3)
    options = parser.parse_args()
    fixture = (ROOT / FIXTURE).read_bytes()
    counts = Counter(line.split("|", 1)[0] for line in fixture.decode("ascii").splitlines()
                     if line and not line.startswith("#"))
    if counts.keys() != COVERAGE:
        parser.error("Fixture coverage differs from the 20-profile inventory")
    if options.inventory:
        print(json.dumps({"languages": sorted(LANES), "profiles": counts, "cells": len(counts) * len(LANES)}, indent=2))
        return
    if options.output is None or options.workers < 1:
        parser.error("Supply a fresh --output directory and a positive worker count")
    options.output.mkdir(parents=True)
    lanes = tuple(dict.fromkeys(options.languages or [lane for lane in LANES if lane != "swift" or sys.platform == "darwin"]))
    fixture_hash = sha256(fixture).hexdigest()
    with ThreadPoolExecutor(max_workers=options.workers) as executor:
        reports = dict(executor.map(lambda lane: record(counts, lane, LANES[lane], options.output, fixture_hash), lanes))
    passed = all(result["status"] == "passed" for result in reports.values())
    unchanged = (ROOT / FIXTURE).read_bytes() == fixture
    result = {
        "status": "passed" if passed and unchanged else "failed",
        "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "platform": platform.platform(),
        "fixture": {"sha256": fixture_hash, "counts": counts, "unchanged": unchanged},
        "languages": reports,
    }
    (options.output / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    raise SystemExit(0 if passed and unchanged else 1)


if __name__ == "__main__":
    main()
