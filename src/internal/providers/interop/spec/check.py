"""Replay interop Lean models and audit their transitive axioms."""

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


def check(command, model, output, *, imported=False, executable=False, arguments=()):
    args = [*command, "-E", "hasSorry"]
    if imported:
        args.extend(("-o", str(output / f"{model.stem}.olean")))
    if executable:
        args.append("--run")
    result = subprocess.run(
        [*args, model.name, *map(str, arguments)],
        cwd=model.parent,
        env={**os.environ, "LEAN_PATH": str(output)},
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=180,
    )
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    for closure in re.findall(r"depends on axioms: \[([^]]*)\]", result.stdout, flags=re.S):
        unexpected = {name.strip() for name in closure.split(",")} - KERNEL_AXIOMS
        if unexpected:
            raise SystemExit(f"{model.name}: unexpected axioms {sorted(unexpected)}")


def main():
    lean = shutil.which("lean")
    elan = shutil.which("elan")
    if not lean and not elan:
        raise SystemExit(f"Install {PIN} to check the interop models.")
    command = [lean] if lean else [elan, "run", PIN, "lean"]
    version = subprocess.check_output([*command, "--version"], text=True, timeout=30)
    if PIN.split(":v", 1)[1] not in version:
        raise SystemExit(f"Expected {PIN}, received {version.strip()}")
    print(version.strip(), flush=True)
    with tempfile.TemporaryDirectory(prefix="abc-interop-lean-") as directory:
        output = Path(directory)
        for model in ("InteropDigests", "Ripemd160"):
            check(command, HERE / f"{model}.lean", output, executable=True)
        for model in ("InteroperableOtp", "InteroperableKdf"):
            check(command, HERE / f"{model}.lean", output)
        for model in (
            SRC / "crypto/hash/keccak-p1600/spec/KeccakRound.lean",
            SRC / "internal/providers/sponge/spec/SpongeProfiles.lean",
            HERE / "LegacyKeccak.lean",
        ):
            check(command, model, output, imported=True)
        check(command, HERE / "Keccak256Reference.lean", output, executable=True,
              arguments=(HERE.parent / "vectors.txt",))


if __name__ == "__main__":
    main()
