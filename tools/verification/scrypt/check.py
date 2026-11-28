"""Extract the active Rust scrypt derivation and replay its RFC 7914 proofs."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from tools.verification.scrypt.blockmix_llbc import lean_body as blockmix_body
from tools.verification.scrypt.derive_llbc import lean_body as derive_body
from tools.verification.scrypt.parameters_llbc import lean_body as parameters_body
from tools.verification.scrypt.romix_llbc import lean_body as romix_body
from tools.verification.scrypt.salsa_llbc import SalsaCrate, lean_module, require


ROOT = Path(__file__).resolve().parents[3]
CRATE = ROOT / "src/crypto/kdf/scrypt/impl/rust"
PBKDF2_CRATE = ROOT / "src/crypto/kdf/pbkdf2-hmac-sha256/impl/rust"
SPEC = ROOT / "src/crypto/kdf/scrypt/spec"
TOOLCHAIN = ROOT / "tools/verification/probe/toolchain-candidate.json"
LEAN_PIN = ROOT / "src/lean/lean-toolchain"
PROOF = "ScryptSalsaSource.lean"
BLOCKMIX_PROOF = "ScryptBlockMixSource.lean"
ROMIX_PROOF = "ScryptRomixSource.lean"
DERIVE_PROOF = "ScryptDeriveSource.lean"
PARAMETERS_PROOF = "ScryptParametersSource.lean"
SOURCE_PROOFS = (PROOF, BLOCKMIX_PROOF, ROMIX_PROOF, DERIVE_PROOF, PARAMETERS_PROOF)
SUPPORTED = {"x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"}
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
THEOREMS = {"sourceDoubleRound_refines", "sourceFeed_refines", "sourceSalsa8_refines", "sourceSalsaBytes_refines",
            "alternatingWithSourceSalsa_refines", "sourceBlockMixSeed_refines", "sourceBlockMixInput_refines",
            "sourceBlockMixSerialize_refines", "sourceBlockMixWordTrace_refines", "sourceBlockMixTraversal_refines",
            "sourceBlockMixBlocks_refines", "sourceBlockMixScatter_refines", "sourceBlockMixBytes_refines",
            "sourceRomixIndex_refines", "sourceRomixRead_refines", "sourceRomixRowOffset_refines",
            "sourceRomixRow_in_range", "sourceRomix_refines", "sourceRomix_buffer_lengths",
            "sourceRomix_lane_length", "sourceDeriveInitialIterations_eq", "sourceDeriveFinalIterations_eq",
            "sourceDeriveMaxOutput_eq", "sourceDeriveParameters_eq", "sourceDerive_rejects_output",
            "sourceDerive_rejects_workspace", "sourceDerive_refines", "sourceParametersNew_ordered",
            "sourceParametersNew_success", "sourceParametersNew_complete",
            "sourceParametersNew_rejects_input_before_table", "sourceDeriveFromParameters_refines"}
CONTROLS = {
    "rotation": (".rotate_left(7)", ".rotate_left(6)", PROOF, "sourceDoubleRound_refines"),
    "round_count": ("let mut words = *state;\n    for _ in 0..4 {", "let mut words = *state;\n    for _ in 0..3 {",
                    PROOF, "sourceSalsa8_refines"),
    "blockmix_destination": ("let destination = index / 2 + (index % 2) * (blocks / 2);",
                             "let destination = index / 2 + (index % 2) * (blocks / 2) + 1;",
                             BLOCKMIX_PROOF, "sourceBlockMixTraversal_refines"),
    "blockmix_serialization": ("*bytes = word.to_le_bytes();", "*bytes = word.to_be_bytes();",
                               BLOCKMIX_PROOF, "sourceBlockMixSerialize_refines"),
    "romix_mask": ("let index = low as usize & (cost - 1);", "let index = low as usize | (cost - 1);",
                   ROMIX_PROOF, "sourceRomixIndex_refines"),
    "romix_endian": ("let low = u64::from_le_bytes(last_block.as_chunks::<8>().0[0]);",
                     "let low = u64::from_be_bytes(last_block.as_chunks::<8>().0[0]);",
                     ROMIX_PROOF, "sourceRomixRead_refines"),
    "derive_iterations": ("const ONE: NonZeroU32 = NonZeroU32::MIN;",
                          "const ONE: NonZeroU32 = NonZeroU32::new(2).unwrap();",
                          DERIVE_PROOF, "sourceDeriveInitialIterations_eq"),
    "parameters_cost_guard": ("if cost <= 1", "if cost <= 2",
                              PARAMETERS_PROOF, "sourceParametersNew_ordered"),
    "parameters_workspace_sum": ("|total| total.checked_add(stride)", "|total| total.checked_add(table_bytes)",
                                 PARAMETERS_PROOF, "sourceParametersNew_ordered"),
    "parameters_slice_bound": ("if workspace_bytes > isize::MAX as usize {",
                               "if workspace_bytes > 4_294_967_295usize {",
                               PARAMETERS_PROOF, "sourceParametersNew_ordered"),
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def run(command, work=ROOT, env=None, success=True):
    result = subprocess.run(command, cwd=work, env=env, capture_output=True, encoding="utf-8", errors="replace",
                            timeout=150)
    require((result.returncode == 0) == success,
            f"Unexpected result from {' '.join(map(str, command))}:\n{result.stdout}{result.stderr}")
    return result.stdout.strip(), result.stderr


def toolchain(charon, lean):
    pin = json.loads(TOOLCHAIN.read_bytes())
    charon = Path(charon).resolve(strict=True)
    version = run([str(charon), "version"])[0]
    require(version.endswith(f"({pin['charon']})"), f"Unexpected Charon version {version}")
    rust = run([str(charon), "toolchain-version"])[0]
    require(rust == pin["rust"], f"Unexpected scrypt Rust toolchain {rust}")
    compiler = run(["rustup", "run", rust, "rustc", "-Vv"])[0]
    host = re.search(r"^host: (\S+)$", compiler, re.M)
    require(host is not None and host[1] in SUPPORTED, "Expected a supported scrypt x86-64 extraction host")
    lean_pin = LEAN_PIN.read_text(encoding="utf-8").strip()
    elan = shutil.which("elan")
    lean = [lean] if lean else ([elan, "run", lean_pin, "lean"] if elan else ["lean"])
    lean_version = run([*lean, "--version"])[0]
    require(f"version {lean_pin.split(':v')[1]}," in lean_version, f"Expected {lean_pin}, got {lean_version}")
    return charon, version, rust, compiler, host[1], lean, lean_version


def audit(text):
    rows = re.findall(r"^'Abc\.Refine\.Scrypt\.Source\.(\w+)'\s+"
                      r"(?:depends on axioms:\s*\[([^\]]+)\]|does not depend on any axioms)", text, flags=re.M)
    return {name: [item.strip() for item in axioms.split(",")] if axioms else [] for name, axioms in rows}


def verify(charon, lean, negative_controls, objects=None):
    charon, version, rust, compiler, target, lean, lean_version = toolchain(charon, lean)
    models = ["ScryptBounds.lean", "ScryptFunctional.lean", "ScryptAlternating.lean"]
    src = CRATE / "src/lib.rs"
    inputs = [TOOLCHAIN, LEAN_PIN, src, CRATE / "Cargo.toml", PBKDF2_CRATE / "Cargo.toml", PBKDF2_CRATE / "src/lib.rs",
              ROOT / "tools/build/rust/Cargo.toml",
              ROOT / "tools/build/rust/Cargo.lock", ROOT / "tools/verification/keccak/llbc.py",
              Path(__file__), *(Path(__file__).with_name(name) for name in
                                ("salsa_llbc.py", "blockmix_llbc.py", "romix_llbc.py", "derive_llbc.py",
                                 "parameters_llbc.py")),
              *(SPEC / model for model in (*models, *SOURCE_PROOFS))]

    def hashes():
        return {path.resolve().relative_to(ROOT).as_posix(): digest(path) for path in inputs}

    before = hashes()
    with tempfile.TemporaryDirectory(prefix="abc-scrypt-source-") as scratch:
        work = Path(scratch)

        def extract(label, crate=CRATE):
            ir = work / f"{label}.llbc"
            env = {**os.environ, "RUSTUP_TOOLCHAIN": rust, "CARGO_NET_OFFLINE": "true",
                   "CARGO_TARGET_DIR": str(work / f"{label}-target")}
            locked = ["--locked"] if crate == CRATE else []
            _, stderr = run([str(charon), "cargo", "--preset=aeneas", "--consts", "values", "--start-from-pub",
                             "--dest-file", str(ir), "--", *locked, "--offline", "--lib",
                             "--no-default-features", "--target", target],
                            crate, env)
            artifact = json.loads(ir.read_bytes())
            require(artifact["charon_version"] == version.split()[0], "Unexpected scrypt LLBC release")
            closure = SalsaCrate(artifact, target)
            model = (lean_module(artifact, target) + blockmix_body(closure) + romix_body(closure)
                     + derive_body(closure) + parameters_body(closure))
            return model, {"sha256": digest(ir), "used_default_sysroot_fallback": "falling back to rustc" in stderr}

        def compile_lean(path, success=True):
            command = [*lean, f"--root={work}", "-DwarningAsError=true", "-o", str(path.with_suffix(".olean")), str(path)]
            return "\n".join(run(command, work, {**os.environ, "LEAN_PATH": str(work)}, success))

        model, first = extract("first")
        repeat, second = extract("second")
        require(model == repeat, "Fresh scrypt extractions changed generated Lean")
        generated = work / "SalsaLlbc.lean"
        generated.write_text(model, encoding="utf-8", newline="\n")
        generated_hash = digest(generated)
        for filename in (*models, *SOURCE_PROOFS):
            shutil.copyfile(SPEC / filename, work / filename)
        for path in (*(work / path for path in models), generated):
            compile_lean(path)
        theorems = {}
        for proof in SOURCE_PROOFS:
            theorems.update(audit(compile_lean(work / proof)))
        require(set(theorems) == THEOREMS and all(set(axioms) <= ALLOWED_AXIOMS for axioms in theorems.values()),
                f"Unexpected scrypt Lean audit {theorems}")

        if objects is not None:
            positive = work / "positive"
            positive.mkdir()
            for path in (generated, *work.glob("*.olean")):
                shutil.copyfile(path, positive / path.name)

        controls = {}
        if negative_controls:
            original = src.read_text(encoding="utf-8")
            manifest = ('[package]\nname = "abc-scrypt"\nversion = "0.1.0"\nedition = "2021"\n'
                        f'[dependencies]\nabc-pbkdf2-hmac-sha256 = {{ path = {json.dumps(PBKDF2_CRATE.as_posix())} }}\n')
            for label, (old, new, proof, theorem) in CONTROLS.items():
                require(original.count(old) == 1, f"Expected one scrypt mutation site for {label}")
                crate = work / label
                mutant = crate / "src/lib.rs"
                mutant.parent.mkdir(parents=True)
                mutant.write_text(original.replace(old, new, 1), encoding="utf-8", newline="\n")
                (crate / "Cargo.toml").write_text(manifest, encoding="utf-8", newline="\n")
                altered, ir = extract(label, crate)
                require(altered != model, f"scrypt mutation produced no change for {label}")
                generated.write_text(altered, encoding="utf-8", newline="\n")
                compile_lean(generated)
                for prerequisite in SOURCE_PROOFS[:SOURCE_PROOFS.index(proof)]:
                    compile_lean(work / prerequisite)
                rejected = audit(compile_lean(work / proof, success=False))
                require("sorryAx" in rejected.get(theorem, []),
                        "Changed source failed outside the targeted scrypt refinement")
                controls[label] = {"rust_sha256": digest(mutant), "llbc_sha256": ir["sha256"],
                                   "lean_sha256": digest(generated), "rejected_theorem": theorem}

        require(hashes() == before, "scrypt verification inputs changed during replay")
        if objects is not None:
            objects.parent.mkdir(parents=True, exist_ok=True)
            require(not objects.exists(), "Choose a new scrypt Lean object directory")
            with tempfile.TemporaryDirectory(prefix=".abc-scrypt-objects-", dir=objects.parent) as staged:
                snapshot = Path(staged) / "verified"
                shutil.copytree(positive, snapshot)
                snapshot.rename(objects)
    return {"status": "scrypt_rust_constructor_and_derive_source_checked", "target": target, "charon": version,
            "charon_executable_sha256": digest(charon), "rust": compiler, "lean": lean_version, "sources": before,
            "extractions": [first, second], "generated_lean_sha256": generated_hash,
            "audited_theorems": theorems, "negative_controls": controls}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--charon", default=os.environ.get("ABC_CHARON") or shutil.which("charon"))
    parser.add_argument("--lean", help="standalone Lean executable at the repository pin")
    parser.add_argument("--negative-controls", action="store_true")
    parser.add_argument("--objects", type=Path, help="new directory for the verified positive Lean objects")
    parser.add_argument("--output", type=Path, help="JSON receipt destination")
    args = parser.parse_args()
    if not args.charon:
        parser.exit(1, "Supply pinned Charon through --charon, ABC_CHARON or PATH\n")
    try:
        data = verify(args.charon, args.lean, args.negative_controls, args.objects)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    receipt = json.dumps(data, indent=2) + "\n"
    if args.output:
        args.output.write_text(receipt, encoding="utf-8", newline="\n")
    print(receipt, end="")


if __name__ == "__main__":
    main()
