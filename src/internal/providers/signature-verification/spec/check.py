"""Replay the signature verification Lean models and audit their axioms."""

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


def check(command, model, output, *, module=None, arguments=()):
    args = [*command, "-E", "hasSorry"]
    if module:
        artifact = output / f"{module}.olean"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        args.extend(("-o", str(artifact)))
    else:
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
    tool = shutil.which("lean")
    elan = shutil.which("elan")
    if not tool and not elan:
        raise SystemExit(f"Install {PIN} to check the signature verification models.")
    command = [tool] if tool else [elan, "run", PIN, "lean"]
    version = subprocess.check_output([*command, "--version"], text=True, timeout=30).strip()
    if f"version {PIN.rsplit(':v', 1)[1]}," not in version:
        raise SystemExit(f"Expected {PIN}, received {version}")
    print(version, flush=True)

    with tempfile.TemporaryDirectory(prefix="abc-signature-lean-") as directory:
        output = Path(directory)
        check(command, SRC / "lean/Abc/Foundation/Encoding.lean", output,
              module="Abc/Foundation/Encoding")
        for name in ("sha256", "sha512"):
            model = SRC / "crypto/hash" / name / "spec" / f"{name.title()}Spec.lean"
            check(command, model, output, module=model.stem)
        for module in ("ReferenceInputs", "RsaEncoding", "EcdsaWire"):
            check(command, HERE / f"{module}.lean", output, module=module)
        for replay in ("RsaReferenceVectors", "EcdsaReferenceVectors"):
            check(command, HERE / f"{replay}.lean", output, arguments=(HERE.parent / "vectors.txt",))


if __name__ == "__main__":
    main()
