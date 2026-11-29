"""Replay the KDF composition proofs and shared conformance vectors in Lean."""

import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


SPEC = Path(__file__).resolve().parent
REPO = SPEC.parents[4]
DEPENDENCIES = (
    ("Abc/Foundation/Encoding", REPO / "src/lean/Abc/Foundation/Encoding.lean"),
    ("KeccakRound", REPO / "src/crypto/hash/keccak-p1600/spec/KeccakRound.lean"),
    ("SpongeProfiles", SPEC.parent.parent / "sponge/spec/SpongeProfiles.lean"),
    ("SpongeFrames", SPEC.parent.parent / "sponge/spec/SpongeFrames.lean"),
    ("Sha256Spec", REPO / "src/crypto/hash/sha256/spec/Sha256Spec.lean"),
    ("Sha512Spec", REPO / "src/crypto/hash/sha512/spec/Sha512Spec.lean"),
    ("KeyDerivation", SPEC / "KeyDerivation.lean"),
    ("KeyDerivationReference", SPEC / "KeyDerivationReference.lean"),
)


def run(arguments, env=None):
    result = subprocess.run(
        arguments,
        cwd=REPO,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=360,
        check=False,
    )
    if result.returncode:
        raise SystemExit(f"{arguments[0]} exited {result.returncode}\n{result.stdout}{result.stderr}")
    if result.stdout.strip():
        print(result.stdout.strip(), flush=True)
    if result.stderr.strip():
        print(result.stderr.strip(), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", default="lean")
    parser.add_argument("--vectors", type=Path, default=SPEC.parent / "vectors.txt")
    args = parser.parse_args()

    run([args.lean, "--version"])
    with TemporaryDirectory(prefix="abc-kdf-lean-") as directory:
        scratch = Path(directory)
        env = {**os.environ, "LEAN_PATH": str(scratch)}
        for module, source in DEPENDENCIES:
            output = scratch / f"{module}.olean"
            output.parent.mkdir(parents=True, exist_ok=True)
            run([args.lean, "-E", "hasSorry", "-o", str(output), str(source.relative_to(REPO))], env)
        driver = str((SPEC / "KeyDerivationVectors.lean").relative_to(REPO))
        run([args.lean, "-E", "hasSorry", "--run", driver, str(args.vectors.resolve())], env)


if __name__ == "__main__":
    main()
