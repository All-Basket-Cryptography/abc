"""Verify the key-derivation profiles through the public algorithm entry points."""

import os
from pathlib import Path
import sys

from .extended import replay_fixture

SOURCE = "src/internal/providers/key-derivation"
FIXTURE = f"{SOURCE}/vectors.txt"
GO_CHECK = "../../tools/compatibility/portfolio/go/key_derivation_test.go"
PYTHON = [sys.executable, "-B"]
SWIFT = ["swift", "run", "--package-path", "tools/compatibility/portfolio/swift", "--scratch-path",
         str(Path(os.environ.get("ABC_ARTIFACT_DIR", ".abc")) / "swift-key-derivation"),
         "--configuration", "release", "abc-key-derivation-kat"]

LANES = {
    "c": [*PYTHON, f"{SOURCE}/c/check.py", "--ubsan", FIXTURE],
    "cpp": [*PYTHON, f"{SOURCE}/cpp/check.py", "--ubsan", FIXTURE],
    "csharp": [*PYTHON, f"{SOURCE}/csharp/check.py", "--vectors", FIXTURE],
    "go": ["go", "test", "-C", "src/crypto", "-count=1", "-v", GO_CHECK],
    "java": [*PYTHON, f"{SOURCE}/java/check.py", "--language", "java", "--vectors", FIXTURE],
    "javascript": ["node", f"{SOURCE}/check-ecmascript.mjs", "javascript", FIXTURE],
    "kotlin": [*PYTHON, f"{SOURCE}/java/check.py", "--language", "kotlin", "--vectors", FIXTURE],
    "python": [*PYTHON, f"{SOURCE}/python/check.py", FIXTURE],
    "rust": ["cargo", "+1.92.0", "run", "--release", "--locked", "--manifest-path",
             f"{SOURCE}/rust/Cargo.toml", "-p", "abc-key-derivation-vectors", "--bin",
             "abc-key-derivation-kat", "--", FIXTURE],
    "swift": [*SWIFT, FIXTURE],
    "typescript": ["node", f"{SOURCE}/check-ecmascript.mjs", "typescript", FIXTURE],
}

BENCHMARKS = {
    "c": [*PYTHON, f"{SOURCE}/c/check.py", "--benchmark"],
    "cpp": [*PYTHON, f"{SOURCE}/cpp/check.py", "--benchmark"],
    "csharp": [*PYTHON, f"{SOURCE}/csharp/check.py", "--benchmark"],
    "go": ["go", "test", "-C", "src/crypto", "-count=1", "-run", "^$", "-bench", ".",
           "-benchtime=50ms", GO_CHECK],
    "java": [*PYTHON, f"{SOURCE}/java/check.py", "--language", "java", "--benchmark"],
    "javascript": [*LANES["javascript"], "--bench"],
    "kotlin": [*PYTHON, f"{SOURCE}/java/check.py", "--language", "kotlin", "--benchmark"],
    "python": [*LANES["python"], "--bench"],
    "rust": [*LANES["rust"][:-1], "--benchmark"],
    "swift": [*SWIFT, "--benchmark"],
    "typescript": [*LANES["typescript"], "--bench"],
}


if __name__ == "__main__":
    replay_fixture(__doc__, FIXTURE, LANES)
