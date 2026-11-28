"""Integrate complete portable AES block source proofs into the field replay."""

import json
from pathlib import Path

from block_model import translate_blocks
from translate import require


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = ROOT / "src/crypto/cipher/aes256/spec"
SPEC_MODULES = ["Aes256Byte.lean", "Aes256SboxTable.lean", "Aes256Block.lean"]
PROOF = SPEC / "Aes256BlockSourceRefinement.lean"
INPUTS = [Path(__file__).resolve(), HERE / "block_llbc.py", HERE / "block_model.py",
          *(SPEC / module for module in SPEC_MODULES), PROOF]
THEOREMS = {f"Abc.Refine.Aes256.Block.{name}" for name in
            ("source_sbox_refines_fips", "source_inverseSbox_refines_fips", "source_shiftRows_refines_fips",
             "source_inverseShiftRows_refines_fips", "source_mixColumn_refines_fips",
             "source_inverseMixColumn_refines_fips", "source_schedule_refines_fips", "source_encrypt_rounds_refine",
             "source_decrypt_rounds_refine", "source_encrypt_refines_fips", "source_decrypt_refines_fips",
             "source_decrypt_encrypt")}


def check_blocks(options, run, execute, compile_module, objects, crate, selection, target, artifacts, digest,
                 axiom_pattern, allowed):
    def model(directory, artifact):
        source = directory / "Aes256BlockLlbc.lean"
        source.write_text(translate_blocks(artifact, target), encoding="utf-8", newline="\n")
        return source

    first, second = (model(path, artifact) for path, artifact in artifacts)
    require(digest(first) == digest(second), "Non-reproducible complete AES block model")
    compile_module("compile-block-source", first, objects, [objects])
    for module in SPEC_MODULES:
        compile_module(f"compile-{Path(module).stem}", SPEC / module, objects, [objects])
    proof = compile_module("compile-block-proof", PROOF, objects, [objects])
    rows = axiom_pattern.findall(proof.stdout)
    require(len(rows) == len(THEOREMS) and {name for name, _ in rows} == THEOREMS,
            "Unexpected complete AES block theorem audit")
    axioms = {name: [value.strip() for value in result.split(",") if value.strip()] for name, result in rows}
    require(all(set(assumptions) <= allowed for assumptions in axioms.values()), "Unapproved complete AES block axiom")

    original = crate / "src/lib.rs"
    source_text = original.read_text(encoding="utf-8")
    controls = {}

    def extract_mutant(label, old, new):
        require(source_text.count(old) == 1, f"Expected one source occurrence for the AES {label} control")
        directory = run / label
        directory.mkdir()
        source = directory / "lib.rs"
        source.write_text(source_text.replace(old, new, 1), encoding="utf-8", newline="\n")
        raw = directory / "aes256.llbc"
        execute(f"extract-{label}", [options.charon, "rustc", *selection, "--dest-file", raw, "--", source,
                                    "--crate-name", "abc_aes256", "--crate-type", "lib", "--edition", "2021",
                                    "--target", target], cwd=directory)
        return directory, raw, json.loads(raw.read_bytes())

    if options.check_mutants:
        label = "sbox-affine"
        directory, raw, artifact = extract_mutant(label, "^ 0x63\n", "^ 0x62\n")
        mutant = model(directory, artifact)
        require(digest(mutant) != digest(first), "Changing the Rust S-box did not change its Lean model")
        compile_module(f"compile-{label}", mutant, directory, [directory, objects])
        rejected = compile_module(f"reject-{label}", PROOF, directory, [directory, objects], checked=False)
        evidence = {name: assumptions for name, assumptions in axiom_pattern.findall(rejected.stdout)}
        require(rejected.returncode != 0 and "sorryAx" in evidence.get("Abc.Refine.Aes256.Block.source_sbox_refines_fips", ""),
                "Lean did not reject the source-mutated AES S-box refinement")
        controls[label] = {"status": "rejected_by_lean", "llbc_sha256": digest(raw),
                           "model_sha256": digest(mutant), "log": f"reject-{label}.log"}

        for label, old, new, method in (
            ("schedule-rcon", "let mut rcon = 1;", "let mut rcon = 2;", "new"),
            ("encrypt-direction", "shift_rows(block, 1);", "shift_rows(block, 2);", "encrypt"),
            ("decrypt-parity", "mul_x(mul_x(column[0] ^ column[2]))", "mul_x(mul_x(column[0] ^ column[1]))", "decrypt"),
        ):
            directory, raw, artifact = extract_mutant(label, old, new)
            try:
                model(directory, artifact)
            except ValueError as error:
                require(str(error).startswith(f"Rust AES {method} differs from its "),
                        f"AES {label} failed outside its symbolic output comparison: {error}")
                log = run / f"reject-{label}.log"
                log.write_text(str(error) + "\n", encoding="utf-8", newline="\n")
                controls[label] = {"status": "rejected_by_symbolic_replay", "llbc_sha256": digest(raw), "log": log.name}
            else:
                raise ValueError(f"Accepted source-mutated AES {label}")

    return {"status": "source_symbolic_replay_and_lean_refinement_checked",
            "first_lean_model_sha256": digest(first), "second_lean_model_sha256": digest(second),
            "theorems": axioms, "negative_checks": controls}
