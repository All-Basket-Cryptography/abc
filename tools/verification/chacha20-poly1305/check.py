"""Replay exact portable ChaCha20-Poly1305 seal/open source against Lean."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import mkdtemp

from .llbc import SELECTION, require
from .translate import translate


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ALGORITHM = ROOT / "src/crypto/aead/chacha20-poly1305"
CRATE = ALGORITHM / "impl/rust"
CHACHA = ROOT / "src/crypto/cipher/chacha20/impl/rust"
POLY = ROOT / "src/crypto/mac/poly1305/impl/rust"
PIN = ROOT / "tools/verification/probe/toolchain-candidate.json"
RFC = ALGORITHM / "spec/ChaCha20Poly1305Rfc.lean"
PROOF = ALGORITHM / "spec/ChaCha20Poly1305Source.lean"
MODEL = "ChaCha20Poly1305Llbc.lean"
INPUTS = [PIN, RFC, PROOF, Path(__file__).resolve(), HERE / "llbc.py", HERE / "translate.py",
          HERE.parent / "pbkdf2/llbc.py", HERE.parent / "keccak/llbc.py",
          ROOT / "tools/build/rust/Cargo.toml", ROOT / "tools/build/rust/Cargo.lock",
          *(base / path for base in (CRATE, CHACHA, POLY) for path in ("Cargo.toml", "src/lib.rs"))]
THEOREMS = {f"Abc.Refine.ChaCha20Poly1305.{name}" for name in (
    "sourceLengthCheck_refines", "sourcePadding_refines", "sourceLengthBytes_refines", "sourceChunks_refines",
    "sourceTagDifference_refines", "sourceTagCheck_refines", "sourceAuthenticate_calls", "sourceSeal_calls",
    "sourceOpen_calls", "sourceAuthenticate_refines", "sourceSeal_refines", "sourceOpen_refines", "sourceSeal_overlength",
    "sourceOpen_overlength", "sourceOpen_error_preserves_bytes", "sourceOpen_rejects_wrong_tag",
    "sourceSeal_error_preserves_bytes", "sourceSeal_buffer_length", "sourceOpen_buffer_length", "sourceOpen_seal_roundtrip",
)}
AXIOM = re.compile(r"^'([^']+)' (?:depends on axioms:\s*\[([^\]]*)\]|does not depend on any axioms)$", re.M)
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def hashes():
    return {path.relative_to(ROOT).as_posix(): digest(path) for path in INPUTS}


def replay(options, run, objects):
    inputs = hashes()
    pin = json.loads(PIN.read_bytes())
    env = {**os.environ, "RUSTUP_TOOLCHAIN": pin["rust"], "CARGO_NET_OFFLINE": "true"}

    def execute(label, command, *, cwd=ROOT, overrides=None, checked=True):
        command = list(map(str, command))
        result = subprocess.run(command, cwd=cwd, env={**env, **(overrides or {})}, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=180)
        log = run / f"{label}.log"
        log.write_text(json.dumps(command) + "\n" + result.stdout + result.stderr, encoding="utf-8", newline="\n")
        require(not checked or result.returncode == 0, f"{label} failed. See {log}")
        return result

    charon = execute("charon-version", [options.charon, "version"]).stdout.strip()
    pin_rust = execute("charon-rust-pin", [options.charon, "toolchain-version"]).stdout.strip()
    require(charon.endswith(f"({pin['charon']})") and pin_rust == pin["rust"], "Unexpected AEAD extraction versions")
    rust = execute("rust-version", ["rustc", "-Vv"]).stdout.strip()
    host = re.search(r"^host: (\S+)$", rust, re.M)
    require(host and host[1] in {"x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"}, "Unsupported AEAD replay host")
    target = host[1]
    lean = execute("lean-version", [options.lean, "--version"]).stdout.strip()
    require(f"version {pin['lean'].split(':v')[-1]}," in lean, "Unexpected AEAD Lean version")
    selection = ["--preset=aeneas", "--consts", "values", *(arg for start in SELECTION for arg in ("--start-from", start))]
    build = ["--locked", "--offline", "--no-default-features", "--lib", "--target", target]

    def extract(label, directory, crate):
        raw = directory / "aead.llbc"
        execute(f"extract-{label}", [options.charon, "cargo", *selection, "--dest-file", raw, "--", *build], cwd=crate,
                overrides={"CARGO_TARGET_DIR": str(directory / "target")})
        return raw

    def emit(raw):
        model = raw.with_name(MODEL)
        model.write_text(translate(json.loads(raw.read_bytes()), target), encoding="utf-8", newline="\n")
        return model

    def compile_module(label, file, directory, lookup, *, checked=True):
        directory.mkdir(parents=True, exist_ok=True)
        return execute(label, [options.lean, f"--root={file.parent}", "-DwarningAsError=true", "-o",
                               directory / file.with_suffix(".olean").name, file],
                       overrides={"LEAN_PATH": os.pathsep.join(map(str, lookup))}, checked=checked)

    attempts = {}
    generated = []
    for label in ("first", "second"):
        directory = run / label
        directory.mkdir()
        raw = extract(label, directory, CRATE)
        file = emit(raw)
        generated.append(file)
        attempts[label] = {"llbc_sha256": digest(raw), "lean_model_sha256": digest(file)}
    require(attempts["first"]["lean_model_sha256"] == attempts["second"]["lean_model_sha256"],
            "Independent AEAD Lean models differ")
    compile_module("compile-rfc", RFC, objects, [objects])
    compile_module("compile-model", generated[0], objects, [objects])
    proof = compile_module("compile-proof", PROOF, objects, [objects])
    rows = AXIOM.findall(proof.stdout)
    require(len(rows) == len(THEOREMS) and {name for name, _ in rows} == THEOREMS, "Unexpected AEAD theorem inventory")
    axioms = {name: [item.strip() for item in values.split(",") if item.strip()] for name, values in rows}
    require(all(set(values) <= ALLOWED for values in axioms.values()), "Unapproved AEAD proof axiom")

    negative = {}
    if options.check_mutants:
        negative = check_mutants(run, objects, extract, emit, execute, compile_module, attempts["first"]["lean_model_sha256"])
    require(hashes() == inputs, "AEAD source inputs changed during checking")
    if options.model_output:
        options.model_output.parent.mkdir(parents=True, exist_ok=True)
        options.model_output.write_bytes(generated[0].read_bytes())
    return {"status": "source_symbolic_replay_and_lean_refinement_checked", "target": target, "rust": rust,
            "charon": charon, "lean": lean, "selection": selection, "cargo": build, "source_digests": inputs,
            **attempts, "theorems": axioms, "negative_checks": negative}


def check_mutants(run, objects, extract, emit, execute, compile_module, model_digest):
    manifest = ('[package]\nname = "abc-chacha20-poly1305"\nversion = "0.1.0"\nedition = "2021"\n'
                '[workspace]\n[dependencies]\nabc-chacha20 = { path = ' + json.dumps(CHACHA.as_posix())
                + ' }\nabc-poly1305 = { path = ' + json.dumps(POLY.as_posix()) + ' }\n')
    original = (CRATE / "src/lib.rs").read_text(encoding="utf-8")

    def mutant(label, old, new):
        require(original.count(old) == 1, f"Expected one source expression for AEAD {label}")
        directory = run / label
        (directory / "src").mkdir(parents=True)
        (directory / "Cargo.toml").write_text(manifest, encoding="utf-8", newline="\n")
        (directory / "src/lib.rs").write_text(original.replace(old, new, 1), encoding="utf-8", newline="\n")
        execute(f"lock-{label}", ["cargo", "generate-lockfile", "--offline"], cwd=directory)
        return extract(label, directory, directory)

    raw = mutant("payload-bound", "u32::MAX as u64 * BLOCK_BYTES as u64;", "u32::MAX as u64 * BLOCK_BYTES as u64 - 1;")
    modified = emit(raw)
    require(digest(modified) != model_digest, "Changing the Rust AEAD limit did not change its Lean model")
    directory = modified.parent
    compile_module("compile-payload-bound", modified, directory, [directory, objects])
    rejected = compile_module("reject-payload-bound", PROOF, directory, [directory, objects], checked=False)
    reports = dict(AXIOM.findall(rejected.stdout))
    require(rejected.returncode != 0 and
            "sorryAx" in reports.get("Abc.Refine.ChaCha20Poly1305.sourceLengthCheck_refines", ""),
            "Lean did not reject the source-mutated AEAD payload bound")
    negative = {"payload-bound": {"status": "rejected_by_lean", "llbc_sha256": digest(raw),
                                  "lean_model_sha256": digest(modified), "log": "reject-payload-bound.log"}}
    one_length = "mac.update(&(aad.len() as u64).to_le_bytes());"
    guard = "if core::hint::black_box(difference) != 0 {"
    for label, old, changed, expected in (
        ("transcript-length", one_length, one_length.replace("aad.len()", "encrypted.len()"),
         "AEAD Poly1305 transcript framing"),
        ("tag-fold", "difference |= candidate ^ expected;", "difference ^= candidate ^ expected;",
         "AEAD tag comparison is not a full XOR/OR fold"),
        ("premature-payload-write", guard, guard + "\n        let _ = apply_keystream(key, nonce, 1, data);",
         "AEAD open_in_place changed the authentication and payload mutation order"),
    ):
        raw = mutant(label, old, changed)
        try:
            emit(raw)
        except ValueError as error:
            require(str(error).startswith(expected), f"AEAD {label} failed outside the expected symbolic check: {error}")
            log = run / f"reject-{label}.log"
            log.write_text(str(error) + "\n", encoding="utf-8", newline="\n")
            negative[label] = {"status": "rejected_by_symbolic_replay", "llbc_sha256": digest(raw), "log": log.name}
        else:
            raise ValueError(f"Accepted source-mutated AEAD {label}")
    return negative


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--charon", default=os.environ.get("ABC_CHARON", "charon"))
    parser.add_argument("--lean", default=os.environ.get("ABC_LEAN", "lean"))
    parser.add_argument("--output", type=Path, default=ROOT / ".abc/chacha20-poly1305-extraction")
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--model-output", type=Path)
    parser.add_argument("--check-mutants", action="store_true")
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=True)
    run = Path(mkdtemp(prefix="run-", dir=options.output.resolve()))
    result = replay(options, run, options.objects.resolve() if options.objects else run / "objects")
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({**result, "path": str(run)}, indent=2))


if __name__ == "__main__":
    main()
