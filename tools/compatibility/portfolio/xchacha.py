"""Replay both XChaCha profiles through the 11 native language entry points."""
import sys

from .aes_aead import replay_fixture

SOURCE = "src/crypto/providers/xchacha"
FIXTURE = f"{SOURCE}/vectors.txt"
PROFILES = {"xchacha20", "xchacha20-poly1305"}
LANES = {
    "c": [sys.executable, "-B", f"{SOURCE}/c/check.py", "--language", "c", "--ubsan"],
    "cpp": [sys.executable, "-B", f"{SOURCE}/c/check.py", "--language", "cpp", "--ubsan"],
    "csharp": [sys.executable, "-B", f"{SOURCE}/csharp/check.py"],
    "go": ["go", "test", "-C", f"{SOURCE}/go", "-mod=readonly", "-count=1", "-v", "."],
    "java": [sys.executable, "-B", f"{SOURCE}/java/check.py", "--language", "java"],
    "javascript": ["node", f"{SOURCE}/check-ecmascript.mjs", "javascript", FIXTURE],
    "kotlin": [sys.executable, "-B", f"{SOURCE}/java/check.py", "--language", "kotlin"],
    "python": [sys.executable, "-B", f"{SOURCE}/python/check.py", FIXTURE],
    "rust": ["cargo", "+1.92.0", "run", "--release", "--locked", "--offline", "--manifest-path",
             f"{SOURCE}/rust/Cargo.toml", "--bin", "abc-xchacha-kat", "--", FIXTURE],
    "swift": ["swift", "run", "--package-path", f"{SOURCE}/swift", "--scratch-path", ".abc/swift-xchacha",
              "--configuration", "release", "-Xswiftc", "-warnings-as-errors", "abc-xchacha-kat", FIXTURE],
    "typescript": ["node", f"{SOURCE}/check-ecmascript.mjs", "typescript", FIXTURE],
}


if __name__ == "__main__":
    replay_fixture(__doc__, FIXTURE, PROFILES, LANES)
