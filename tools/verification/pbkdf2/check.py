"""Check source-linked PBKDF2 against the Lean RFC 8018 model."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import mkdtemp
import tomllib

from .llbc import require
from .translate import translate


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEAF = ROOT / "src/crypto/kdf/pbkdf2-hmac-sha256"
CRATE = LEAF / "impl/rust"
HMAC = ROOT / "src/crypto/mac/hmac-sha256"
SHA = ROOT / "src/crypto/hash/sha256"
FOUNDATION = ROOT / "src/lean"
PIN = ROOT / "tools/verification/probe/toolchain-candidate.json"
SUPPORT = [FOUNDATION / "Abc/Foundation/Encoding.lean", SHA / "spec/Sha256Spec.lean", HMAC / "spec/HmacSpec.lean",
           LEAF / "spec/Pbkdf2Spec.lean", LEAF / "spec/Pbkdf2HmacContract.lean"]
PROOF = LEAF / "spec/Pbkdf2SourceRefinement.lean"
INPUTS = [PIN, *SUPPORT, PROOF, HERE / "llbc.py", HERE / "translate.py", Path(__file__).resolve(),
          HERE.parent / "keccak/llbc.py", ROOT / "tools/build/rust/Cargo.toml", ROOT / "tools/build/rust/Cargo.lock",
          *(base / path for base in (CRATE, HMAC / "impl/rust", SHA / "impl/rust")
            for path in ("Cargo.toml", "src/lib.rs"))]
FIELDS = ("validate_refines", "index_refines", "u32_index_exact", "prf_refines", "rounds_refine", "block_refines",
          "derive_success", "derive_rejects", "derive_refines", "one_iteration")
THEOREMS = {f"Abc.Refine.Pbkdf2.source_{name}" for name in FIELDS}
AXIOM = re.compile(r"^'([^']+)' (?:depends on axioms:\s*\[([^\]]*)\]|does not depend on any axioms)$", re.M)
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def source_digests():
    return {file.relative_to(ROOT).as_posix(): digest(file) for file in INPUTS}


def replay(options, run, objects):
    source = source_digests()
    pin = json.loads(PIN.read_bytes())
    dependencies = tomllib.loads((CRATE / "Cargo.toml").read_text(encoding="utf-8"))["dependencies"]
    prepared_features = dependencies["abc-hmac-sha256"]["features"]
    require(prepared_features == ["prepared-key"], "Expected the production PBKDF2 prepared HMAC feature")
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
    rust_pin = execute("charon-rust-pin", [options.charon, "toolchain-version"]).stdout.strip()
    require(charon.endswith(f"({pin['charon']})") and rust_pin == pin["rust"], "Unexpected PBKDF2 extraction toolchain")
    rust = execute("rust-version", ["rustc", "-Vv"]).stdout.strip()
    host = re.search(r"^host: (\S+)$", rust, re.M)
    require(host and host[1] in {"x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"}, "Unsupported PBKDF2 replay host")
    target = host[1]
    lean = execute("lean-version", [options.lean, "--version"]).stdout.strip()
    require(f"version {pin['lean'].split(':v')[-1]}," in lean, "Unexpected PBKDF2 Lean pin")
    selection = ["--preset=aeneas", "--consts", "values", "--start-from", "crate::derive"]
    build = ["--locked", "--offline", "--no-default-features", "--lib", "--target", target]

    def extract(label, directory, crate):
        raw = directory / "pbkdf2.llbc"
        execute(f"extract-{label}", [options.charon, "cargo", *selection, "--dest-file", raw, "--", *build], cwd=crate,
                overrides={"CARGO_TARGET_DIR": str(directory / "target")})
        return raw

    def emit(raw):
        artifact = json.loads(raw.read_bytes())
        model = raw.with_name("Pbkdf2Llbc.lean")
        model.write_text(translate(artifact, target), encoding="utf-8", newline="\n")
        return model

    def compile_module(label, source_, module, lookup, *, root=None, checked=True):
        module.parent.mkdir(parents=True, exist_ok=True)
        return execute(label, [options.lean, f"--root={root or source_.parent}", "-DwarningAsError=true", "-o", module, source_],
                       overrides={"LEAN_PATH": os.pathsep.join(map(str, lookup))}, checked=checked)

    passes = {}
    models = []
    for label in ("first", "second"):
        directory = run / label
        directory.mkdir()
        raw = extract(label, directory, CRATE)
        model = emit(raw)
        models.append(model)
        passes[label] = {"llbc_sha256": digest(raw), "lean_model_sha256": digest(model)}
    require(passes["first"]["lean_model_sha256"] == passes["second"]["lean_model_sha256"],
            "Independent PBKDF2 models differ")
    for file in SUPPORT:
        base = FOUNDATION if file.is_relative_to(FOUNDATION) else file.parent
        compile_module(f"compile-{file.stem}", file, objects / file.relative_to(base).with_suffix(".olean"), [objects], root=base)
    compile_module("compile-model", models[0], objects / "Pbkdf2Llbc.olean", [objects])
    proof = compile_module("compile-proof", PROOF, objects / "Pbkdf2SourceRefinement.olean", [objects])
    rows = AXIOM.findall(proof.stdout)
    require(len(rows) == len(THEOREMS) and {name for name, _ in rows} == THEOREMS, "Unexpected PBKDF2 theorem inventory")
    axioms = {name: [part.strip() for part in values.split(",") if part.strip()] for name, values in rows}
    require(all(set(values) <= ALLOWED_AXIOMS for values in axioms.values()), "Unexpected PBKDF2 proof axiom")

    negative = {}
    if options.check_mutants:
        provider = (HMAC / "impl/rust").as_posix()
        manifest = ('[package]\nname = "abc-pbkdf2-hmac-sha256"\nversion = "0.1.0"\nedition = "2021"\n'
                    '[workspace]\n[dependencies]\nabc-hmac-sha256 = {path = '
                    + json.dumps(provider) + ', features = ["prepared-key"]}\n')
        original = (CRATE / "src/lib.rs").read_text(encoding="utf-8")

        def mutant(label, before, after):
            require(original.count(before) == 1, f"Expected one PBKDF2 control expression for {label}")
            directory = run / label
            (directory / "src").mkdir(parents=True)
            (directory / "src/lib.rs").write_text(original.replace(before, after, 1), encoding="utf-8", newline="\n")
            (directory / "Cargo.toml").write_text(manifest, encoding="utf-8", newline="\n")
            execute(f"lock-{label}", ["cargo", "generate-lockfile", "--offline"], cwd=directory)
            return extract(label, directory, directory)

        raw = mutant("salt-limit", "if salt > MAX_INPUT_BYTES - 4", "if salt > MAX_INPUT_BYTES - 5")
        modified = emit(raw)
        require(digest(modified) != digest(models[0]), "Changing the salt limit did not change the PBKDF2 model")
        directory = modified.parent
        compile_module("compile-salt-limit", modified, directory / "Pbkdf2Llbc.olean", [directory, objects])
        rejected = compile_module("reject-salt-limit", PROOF, directory / "Pbkdf2SourceRefinement.olean",
                                  [directory, objects], checked=False)
        reports = dict(AXIOM.findall(rejected.stdout))
        require(rejected.returncode != 0 and "sorryAx" in reports.get("Abc.Refine.Pbkdf2.source_validate_refines", ""),
                "Lean did not reject the source-mutated PBKDF2 salt guard")
        negative["salt-limit"] = {"status": "rejected_by_lean", "llbc_sha256": digest(raw),
                                  "lean_model_sha256": digest(modified), "log": "reject-salt-limit.log"}

        for label, before, after, why in (
            ("block-index", "index as u32 + 1", "index as u32 + 2", "PBKDF2 block counter"),
            ("round-xor", "*byte ^= term;", "*byte = term;", "PBKDF2 round does not replace U"),
        ):
            raw = mutant(label, before, after)
            try:
                emit(raw)
            except ValueError as error:
                require(str(error).startswith(why), f"PBKDF2 {label} failed outside the expected symbolic check: {error}")
                log = run / f"reject-{label}.log"
                log.write_text(str(error) + "\n", encoding="utf-8", newline="\n")
                negative[label] = {"status": "rejected_by_symbolic_replay", "llbc_sha256": digest(raw), "log": log.name}
            else:
                raise ValueError(f"Accepted source-mutated PBKDF2 {label}")

    require(source == source_digests(), "PBKDF2 inputs changed during replay")
    if options.model_output:
        options.model_output.parent.mkdir(parents=True, exist_ok=True)
        options.model_output.write_bytes(models[0].read_bytes())
    return {"status": "source_symbolic_replay_and_lean_refinement_checked", "target": target, "rust": rust, "charon": charon,
            "lean": lean, "selection": selection, "cargo": build, "dependency_features": {"abc-hmac-sha256": prepared_features},
            "source_digests": source, **passes, "theorems": axioms, "negative_checks": negative}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--charon", default=os.environ.get("ABC_CHARON", "charon"))
    parser.add_argument("--lean", default=os.environ.get("ABC_LEAN", "lean"))
    parser.add_argument("--output", type=Path, default=ROOT / ".abc/pbkdf2-extraction")
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--model-output", type=Path)
    parser.add_argument("--check-mutants", action="store_true")
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=True)
    run = Path(mkdtemp(prefix="run-", dir=options.output.resolve()))
    objects = options.objects.resolve() if options.objects else run / "objects"
    result = replay(options, run, objects)
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({**result, "path": str(run)}, indent=2))


if __name__ == "__main__":
    main()
