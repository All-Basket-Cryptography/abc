"""Replay the AES-CCM and AES-192-GCM profiles across native language entry points."""
import sys

from .extended import replay_fixture

SOURCE = "src/internal/providers/aes-aead"
FIXTURE = f"{SOURCE}/vectors.txt"
LANES = {
    "c": [sys.executable, "-B", f"{SOURCE}/c/check.py", "--language", "c", "--ubsan"],
    "cpp": [sys.executable, "-B", f"{SOURCE}/c/check.py", "--language", "cpp", "--ubsan"],
    "csharp": [sys.executable, "-B", f"{SOURCE}/csharp/check.py"],
    "go": ["go", "test", "-C", "src/crypto", "-count=1", "-v",
           "../../tools/compatibility/portfolio/go/aes_aead_test.go"],
    "java": [sys.executable, "-B", f"{SOURCE}/java/check.py", "--language", "java"],
    "javascript": ["node", f"{SOURCE}/check-ecmascript.mjs", "javascript", FIXTURE],
    "kotlin": [sys.executable, "-B", f"{SOURCE}/java/check.py", "--language", "kotlin"],
    "python": [sys.executable, "-B", f"{SOURCE}/python/check.py", FIXTURE],
    "rust": ["cargo", "+1.92.0", "run", "--release", "--locked", "--offline", "--manifest-path",
             f"{SOURCE}/rust/Cargo.toml", "-p", "abc-aes-aead-vectors", "--bin", "abc-aes-aead-kat", "--", FIXTURE],
    "swift": ["swift", "run", "--package-path", "tools/compatibility/portfolio/swift", "--scratch-path", ".abc/swift-aes-aead",
              "--configuration", "release", "abc-aes-aead-kat", FIXTURE],
    "typescript": ["node", f"{SOURCE}/check-ecmascript.mjs", "typescript", FIXTURE],
}


def main():
    replay_fixture(__doc__, FIXTURE, LANES)


if __name__ == "__main__":
    main()
