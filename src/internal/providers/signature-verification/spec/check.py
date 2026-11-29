"""Replay the signature verification Lean models and audit their axioms."""

import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
SRC = HERE.parents[3]
PIN = (SRC / "lean/lean-toolchain").read_text(encoding="utf-8").strip()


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

    interop_script = HERE.parents[1] / "interop/spec/check.py"
    spec = importlib.util.spec_from_file_location("interop_lean_check", interop_script)
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)

    with tempfile.TemporaryDirectory(prefix="abc-signature-lean-") as directory:
        output = Path(directory)
        harness.check(command, SRC / "lean/Abc/Foundation/Encoding.lean", output,
                      module="Abc/Foundation/Encoding")
        for name in ("sha256", "sha512"):
            model = SRC / "crypto/hash" / name / "spec" / f"{name.title()}Spec.lean"
            harness.check(command, model, output, module=model.stem)
        for module in ("ReferenceInputs", "RsaEncoding", "EcdsaWire"):
            harness.check(command, HERE / f"{module}.lean", output, module=module)
        for replay in ("RsaReferenceVectors", "EcdsaReferenceVectors"):
            harness.check(command, HERE / f"{replay}.lean", output, executable=True,
                          arguments=(HERE.parent / "vectors.txt",))


if __name__ == "__main__":
    main()
