"""Check the Lean sponge theorems and replay the shared public vectors."""

import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


SPEC = Path(__file__).resolve().parent
REPO = SPEC.parents[4]
KECCAK = REPO / "src/crypto/hash/keccak-p1600/spec/KeccakRound.lean"
MODEL = SPEC / "SpongeProfiles.lean"
FRAMES = SPEC / "SpongeFrames.lean"
VECTORS = SPEC / "SpongeVectors.lean"


def run(arguments, cwd, env=None):
    result = subprocess.run(
        arguments,
        cwd=cwd,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=240,
        check=False,
    )
    if result.returncode:
        raise SystemExit(f"{arguments[0]} exited {result.returncode}\n{result.stdout}{result.stderr}")
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.stderr.strip():
        print(result.stderr.strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", default="lean")
    parser.add_argument("--vectors", type=Path, default=SPEC.parent / "vectors.txt")
    args = parser.parse_args()

    run([args.lean, "--version"], REPO)
    with TemporaryDirectory(prefix="abc-sponge-lean-") as directory:
        scratch = Path(directory)
        env = {**os.environ, "LEAN_PATH": str(scratch)}
        for source in (KECCAK, MODEL):
            output = scratch / (source.stem + ".olean")
            run([args.lean, "-E", "hasSorry", "-o", str(output), source.name], source.parent, env)
        run([args.lean, "-E", "hasSorry", FRAMES.name], SPEC, env)
        run([args.lean, "-E", "hasSorry", "--run", VECTORS.name, str(args.vectors.resolve())], SPEC, env)


if __name__ == "__main__":
    main()
