"""Check the AES construction models with the repository's pinned Lean."""

from pathlib import Path
import re
import shutil
import subprocess


HERE = Path(__file__).resolve().parent
PIN = (HERE.parents[3] / "lean/lean-toolchain").read_text(encoding="utf-8").strip()
MODELS = ("AesStorageModes.lean", "AesAuthentication.lean", "AesWrap.lean", "AesWrapPadding.lean")
KERNEL_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def main():
    lean = shutil.which("lean")
    elan = shutil.which("elan")
    if not lean and not elan:
        raise SystemExit(f"Install {PIN} to verify the AES models.")
    command = [lean] if lean else [elan, "run", PIN, "lean"]
    version = subprocess.check_output([*command, "--version"], text=True, timeout=30)
    if PIN.split(":v", 1)[1] not in version:
        raise SystemExit(f"Expected {PIN}, received {version.strip()}")
    print(version.strip(), flush=True)
    for model in MODELS:
        checked = subprocess.run([*command, "-E", "hasSorry", model], cwd=HERE, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        print(checked.stdout, end="", flush=True)
        checked.check_returncode()
        for closure in re.findall(r"depends on axioms: \[([^]]*)\]", checked.stdout, flags=re.S):
            untrusted = {name.strip() for name in closure.split(",")} - KERNEL_AXIOMS
            if untrusted:
                raise SystemExit(f"{model}: unexpected axiom dependencies: {sorted(untrusted)}")


if __name__ == "__main__":
    main()
