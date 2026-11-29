"""Replay AES extension proofs and concrete vectors with pinned Lean."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
SRC = HERE.parents[3]
PIN = (SRC / "lean/lean-toolchain").read_text(encoding="utf-8").strip()
KERNEL_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def check(command, model, output, *, vectors=None):
    args = [*command, "-E", "hasSorry"]
    if vectors is None:
        args.extend(("-o", str(output / f"{model.stem}.olean"), model.name))
    else:
        args.extend(("--run", model.name, str(vectors)))
    result = subprocess.run(
        args,
        cwd=model.parent,
        env={**os.environ, "LEAN_PATH": str(output)},
        encoding="utf-8",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=240 if vectors is None else 360,
    )
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    for closure in re.findall(r"depends on axioms: \[([^]]*)\]", result.stdout, flags=re.S):
        unexpected = {name.strip() for name in closure.split(",")} - KERNEL_AXIOMS
        if unexpected:
            raise SystemExit(f"{model.name}: unexpected axiom dependencies: {sorted(unexpected)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proofs-only", action="store_true")
    parser.add_argument("--vectors", type=Path, default=HERE.parent / "vectors.txt")
    options = parser.parse_args()
    lean = shutil.which("lean")
    elan = shutil.which("elan")
    if not lean and not elan:
        raise SystemExit(f"Install {PIN} to check the AES extension models.")
    command = [lean] if lean else [elan, "run", PIN, "lean"]
    version = subprocess.check_output([*command, "--version"], text=True, timeout=30)
    if f"version {PIN.rsplit(':v', 1)[1]}," not in version:
        raise SystemExit(f"Expected {PIN}, received {version.strip()}")
    print(version.strip(), flush=True)

    primitive = SRC / "crypto/cipher/aes256/spec"
    modes = HERE.parents[1] / "aes-modes/spec"
    gcm = SRC / "crypto/aead/aes256-gcm/spec"
    dependencies = [
        primitive / "Aes256Byte.lean",
        primitive / "Aes256Block.lean",
        modes / "AesStorageModes.lean",
        modes / "AesWrap.lean",
        modes / "AesPrimitive.lean",
        modes / "AesModeInstantiation.lean",
        gcm / "Aes256GcmComposition.lean",
    ]
    with tempfile.TemporaryDirectory(prefix="abc-aes-extensions-lean-") as directory:
        output = Path(directory)
        for model in [*dependencies, *(HERE / f"{name}.lean" for name in ("AesFeedback", "AesCts", "AesGmac"))]:
            check(command, model, output)
        if not options.proofs_only:
            check(command, HERE / "AesExtensionVectors.lean", output, vectors=options.vectors.resolve())


if __name__ == "__main__":
    main()
