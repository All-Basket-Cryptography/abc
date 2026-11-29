"""Check the SHA-512 functional model and its Rust constant tables."""

import argparse
from hashlib import sha256
import json
from math import isqrt
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
FOUNDATION = ROOT / "src/lean"
ALGORITHM = ROOT / "src/crypto/hash/sha512"
SPEC = ALGORITHM / "spec"
RUST = ALGORITHM / "impl/rust/src/lib.rs"
PIN = FOUNDATION / "lean-toolchain"
THEOREMS = {"loadWord_refines", "schedule_refines", "rounds_refine",
            "constantTable_refines", "compress_refines", "source_block_contract",
            "source_digest_contract", "source_trace_contract",
            "Streaming.checkedLength_matches_domain", "Streaming.finalBlocks_bytes",
            "Streaming.update_rejects_without_mutation", "Streaming.foldCompress_refines",
            "Streaming.digestView_refines", "Streaming.finalizeTrace_refines_accepted",
            "Streaming.finalizeTrace_refines_concat"}
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}

CONTRACT = """import Sha512Streaming

namespace Abc.Refine.Sha512

theorem source_block_contract (initial : Registers) (block : List Abc.Spec.Sha512.Byte)
    (width : block.length = 128) :
    toSpecState (compress initial block) = Abc.Spec.Sha512.compress (toSpecState initial) block :=
  compress_refines initial block width

theorem source_digest_contract (message : List Abc.Spec.Sha512.Byte) :
    Streaming.digestView message = Abc.Spec.Sha512.digest message :=
  Streaming.digestView_refines message

theorem source_trace_contract (chunks : List (List Abc.Spec.Sha512.Byte))
    (domain : 8 * chunks.flatten.length < 2 ^ 128) :
    some (Streaming.finalizeTrace chunks) = Abc.Spec.Sha512.digest chunks.flatten :=
  Streaming.finalizeTrace_refines_concat chunks domain

#print axioms source_block_contract
#print axioms source_digest_contract
#print axioms source_trace_contract

end Abc.Refine.Sha512
"""


def literal_words(source, name, width):
    code = re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.S)
    tables = re.findall(rf"\bconst\s+{name}\s*:\s*\[\s*u64\s*;\s*{width}\s*\]\s*=\s*\[([^\]]*)\]\s*;", code)
    if len(tables) != 1:
        raise ValueError(f"Unexpected Rust table declaration for {name}")
    literals = tables[0].strip().rstrip(",").split(",")
    return [int(word.strip().removesuffix("u64").rstrip("_"), 0) for word in literals]


def first_primes(count):
    primes = []
    number = 2
    while len(primes) < count:
        if all(number % divisor for divisor in primes if divisor * divisor <= number):
            primes.append(number)
        number += 1
    return primes


def cube_root_floor(number):
    lower, upper = 0, 1 << ((number.bit_length() + 2) // 3)
    while upper - lower > 1:
        midpoint = (lower + upper) // 2
        if midpoint ** 3 <= number:
            lower = midpoint
        else:
            upper = midpoint
    return lower


def constants(source):
    initial = literal_words(source, "INITIAL_STATE", 8)
    rounds = literal_words(source, "ROUND_CONSTANTS", 80)
    check_constants(initial, rounds)
    return initial, rounds


def check_constants(initial, rounds):
    primes = first_primes(80)
    mask = (1 << 64) - 1
    if initial != [isqrt(p << 128) & mask for p in primes[:8]]:
        raise ValueError("Rust initialization words differ from the FIPS square roots")
    if rounds != [cube_root_floor(p << 192) & mask for p in primes]:
        raise ValueError("Rust round words differ from the FIPS cube roots")


def lean_command(explicit):
    pin = PIN.read_text(encoding="utf-8").strip()
    elan = shutil.which("elan")
    command = [explicit] if explicit else ([elan, "run", pin, "lean"] if elan else ["lean"])
    version = subprocess.check_output([*command, "--version"], encoding="utf-8", timeout=20).strip()
    return command, version


def check_negative(work, compile_lean, initial, rounds):
    try:
        check_constants(initial, [rounds[0] ^ 1, *rounds[1:]])
    except ValueError:
        pass
    else:
        raise ValueError("An altered Rust round constant passed the mathematical table check")
    model = (SPEC / "Sha512Compression.lean").read_text(encoding="utf-8")
    mutant = work / "Sha512CompressionMutant.lean"
    mutant.write_text(model.replace("rotate r.e 14", "rotate r.e 15", 1), encoding="utf-8")
    result = compile_lean(mutant, work / "Sha512CompressionMutant.olean", expect_success=False)
    if "sorryAx" not in theorem_audit(result).get("rounds_refine", []):
        raise ValueError(f"The altered round did not invalidate rounds_refine:\n{result}")
    padding_model = (SPEC / "Sha512Streaming.lean").read_text(encoding="utf-8")
    padding_mutant = work / "Sha512StreamingMutant.lean"
    padding_mutant.write_text(padding_model.replace("pending ++ [0x80]", "pending ++ [0x81]", 1), encoding="utf-8")
    result = compile_lean(padding_mutant, work / "Sha512StreamingMutant.olean", expect_success=False)
    if "sorryAx" not in theorem_audit(result).get("Streaming.finalBlocks_bytes", []):
        raise ValueError(f"The altered padding did not invalidate finalBlocks_bytes:\n{result}")
    return ["rust_constant_rejected", "lean_round_equality_rejected", "lean_padding_equality_rejected"]


def theorem_audit(output):
    reports = re.findall(
        r"^'Abc\.Refine\.Sha512\.((?:Streaming\.)?\w+)' (?:depends on axioms:\s*\[([^\]]+)\]|does not depend on any axioms)",
        output, flags=re.M,
    )
    return {name: [axiom.strip() for axiom in axioms.split(",")] if axioms else []
            for name, axioms in reports}


def verify(command, version, negative):
    files = [RUST, PIN, FOUNDATION / "Abc/Foundation/Encoding.lean",
             SPEC / "Sha512Spec.lean", SPEC / "Sha512Compression.lean", SPEC / "Sha512Streaming.lean",
             Path(__file__).resolve()]

    def hashes():
        return {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in files}

    before = hashes()
    source = RUST.read_text(encoding="utf-8")
    initial_words, round_words = constants(source)
    with tempfile.TemporaryDirectory(prefix="abc-sha512-formal-") as directory:
        work = Path(directory)

        def compile_lean(path, output, expect_success=True):
            result = subprocess.run(
                [*command, f"--root={work}", "-E", "hasSorry", "-o", str(output), str(path)],
                cwd=work, env={**os.environ, "LEAN_PATH": str(work)}, encoding="utf-8",
                capture_output=True, timeout=90,
            )
            log = result.stdout + result.stderr
            if (result.returncode == 0) != expect_success:
                raise ValueError(f"Unexpected Lean result for {path.name}:\n{log}")
            return log

        encoding = work / "Abc/Foundation/Encoding.lean"
        encoding.parent.mkdir(parents=True)
        shutil.copyfile(FOUNDATION / "Abc/Foundation/Encoding.lean", encoding)
        compile_lean(encoding, encoding.with_suffix(".olean"))
        generated = work / "Sha512RustConstants.lean"
        tables = ["namespace Abc.Refine.Sha512"]
        for name, words in (("rustInitial", initial_words), ("rustConstants", round_words)):
            entries = ", ".join(f"0x{word:016x}" for word in words)
            tables.append(f"def {name} : Array UInt64 := #[{entries}]")
        tables.append("end Abc.Refine.Sha512")
        generated.write_text(
            "\n".join(tables) + "\n", encoding="utf-8", newline="\n",
        )
        compile_lean(generated, generated.with_suffix(".olean"))
        audit = ""
        for file in ("Sha512Spec.lean", "Sha512Compression.lean", "Sha512Streaming.lean"):
            destination = work / file
            shutil.copyfile(SPEC / file, destination)
            audit += compile_lean(destination, destination.with_suffix(".olean"))
        contract = work / "Sha512Contract.lean"
        contract.write_text(CONTRACT, encoding="utf-8", newline="\n")
        audit += compile_lean(contract, contract.with_suffix(".olean"))
        controls = check_negative(work, compile_lean, initial_words, round_words) if negative else []
        generated_hash = sha256(generated.read_bytes()).hexdigest()

    theorems = theorem_audit(audit)
    if (set(theorems) != THEOREMS or any(set(axioms) - ALLOWED_AXIOMS for axioms in theorems.values())):
        raise ValueError(f"Unexpected theorem or axiom report:\n{audit}")
    return {"status": "sha512_functional_model_checked", "lean": version, "sources": before,
            "generated_constants_sha256": generated_hash, "theorems": theorems, "negative_controls": controls}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", help="use this Lean executable with the repository pin")
    parser.add_argument("--negative-controls", action="store_true", help="confirm that altered inputs fail")
    parser.add_argument("--output", type=Path, help="save the verification receipt to this JSON file")
    args = parser.parse_args()
    try:
        command, version = lean_command(args.lean)
        report = verify(command, version, args.negative_controls)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    envelope = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(envelope, encoding="utf-8", newline="\n")
    print(envelope, end="")


if __name__ == "__main__":
    main()
