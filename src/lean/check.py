"""Build and audit independent Lean specifications in dependency order."""

import argparse
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from graphlib import TopologicalSorter
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
FOUNDATION = ROOT / "src/lean"
PIN = (FOUNDATION / "lean-toolchain").read_text(encoding="utf-8").strip()
KERNEL_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
AXIOM_REPORT = re.compile(r"^'([^\n]+?)'\s+depends on axioms:\s*\[([^]]*)\]", re.MULTILINE)


@dataclass(frozen=True)
class Proof:
    directory: Path
    source: str
    imports: tuple["Proof", ...] = ()
    mode: str = "check"


def suites():
    crypto = ROOT / "src/crypto"
    sha256 = crypto / "hash/sha256/spec"
    hmac = crypto / "mac/hmac-sha256/spec"
    keccak = crypto / "hash/keccak-p1600/spec"
    chacha = crypto / "cipher/chacha20/spec"
    poly1305 = crypto / "mac/poly1305/spec"
    scrypt = crypto / "kdf/scrypt/spec"
    x25519 = crypto / "agreement/x25519/spec"

    encoding = Proof(FOUNDATION, "Abc/Foundation/Encoding.lean", mode="build")
    sha256_spec = Proof(sha256, "Sha256Spec.lean", (encoding,), "build")
    compression = Proof(sha256, "CompressionRefinement.lean", (sha256_spec,), "build")
    streaming = Proof(sha256, "StreamingRefinement.lean", (sha256_spec,), "build")
    hmac_spec = Proof(hmac, "HmacSpec.lean", (sha256_spec,), "build")
    keccak_round = Proof(keccak, "KeccakRound.lean", mode="build")
    keccak_reader = Proof(keccak, "KeccakReader.lean", mode="build")
    counter = Proof(chacha, "ChaCha20Counter.lean", mode="build")
    quarter_round = Proof(chacha, "ChaCha20QuarterRound.lean", mode="build")
    radix = Proof(poly1305, "Poly1305Radix13.lean", mode="build")
    functional = Proof(scrypt, "ScryptFunctional.lean", mode="build")

    return {
        "foundation": (encoding,),
        "sha256": (Proof(sha256, "Checks.lean", (sha256_spec, compression, streaming), "run"),),
        "sha512": (Proof(crypto / "hash/sha512/spec", "Sha512Length.lean"),),
        "sha3": (Proof(crypto / "hash/sha3-256/spec", "Sha3Encoding.lean", (encoding,)),),
        "shake256": (Proof(crypto / "hash/shake256/spec", "Shake256Encoding.lean", (encoding,)),),
        "keccak-reader": (Proof(keccak, "KeccakSpongeRead.lean", (keccak_round, keccak_reader)),),
        "hmac": (compression, Proof(hmac, "HmacPrepared.lean", (hmac_spec, streaming))),
        "hkdf": (Proof(crypto / "kdf/hkdf-sha256/spec", "HkdfSpec.lean", (hmac_spec,)),),
        "pbkdf2": (Proof(crypto / "kdf/pbkdf2-hmac-sha256/spec", "Pbkdf2Spec.lean", (hmac_spec,)),),
        "chacha20": (
            Proof(chacha, "ChaCha20Stream.lean", (counter, quarter_round)),
            Proof(chacha, "ChaCha20WordOutput.lean", (quarter_round,)),
        ),
        "poly1305": (Proof(poly1305, "Poly1305Window.lean", (radix,)),),
        "scrypt": (Proof(scrypt, "ScryptAlternating.lean", (functional,)),),
        "x25519": (Proof(x25519, "X25519Field.lean"), Proof(x25519, "X25519CarryBounds.lean")),
    }


def checked_lean(command, proof, output):
    args = [*command, f"--root={proof.directory}", "-E", "hasSorry"]
    if proof.mode == "build":
        artifact = output / Path(proof.source).with_suffix(".olean")
        artifact.parent.mkdir(parents=True, exist_ok=True)
        args.extend(("-o", artifact))
    elif proof.mode == "run":
        args.append("--run")
    args.append(proof.source)
    env = {**os.environ, "LEAN_PATH": str(output)}
    return subprocess.run(args, cwd=proof.directory, env=env, timeout=90,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", errors="replace")


def replay(command, selected, output, jobs):
    plan = {}
    remaining = list(selected)
    while remaining:
        proof = remaining.pop()
        if proof not in plan:
            plan[proof] = proof.imports
            remaining.extend(proof.imports)
    graph = TopologicalSorter(plan)
    graph.prepare()

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        ready = deque()
        running = {}
        while graph.is_active():
            ready.extend(graph.get_ready())
            while ready and len(running) < jobs:
                proof = ready.popleft()
                running[pool.submit(checked_lean, command, proof, output)] = proof
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in done:
                proof = running.pop(future)
                result = future.result()
                if result.stdout:
                    print(result.stdout, end="", flush=True)
                result.check_returncode()
                for declaration, closure in AXIOM_REPORT.findall(result.stdout):
                    unexpected = {name.strip() for name in closure.split(",")} - KERNEL_AXIOMS
                    if unexpected:
                        raise ValueError(f"{proof.source}: {declaration} depends on unexpected "
                                         f"axioms {sorted(unexpected)}")
                graph.done(proof)


def main():
    available = suites()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", nargs="+", choices=available)
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1),
                        help="maximum concurrent Lean processes (default: up to 4)")
    options = parser.parse_args()
    if options.jobs < 1:
        parser.error("--jobs must be at least 1")

    elan, lean = shutil.which("elan"), shutil.which("lean")
    if elan:
        command = [elan, "run", PIN, "lean"]
    elif lean:
        command = [lean]
    else:
        parser.exit(1, f"Lean toolchain unavailable: {PIN}\n")

    try:
        version = subprocess.check_output([*command, "--short-version"], text=True, timeout=30).strip()
        if version != PIN.rsplit(":v", 1)[1]:
            raise ValueError(f"Expected {PIN}, received Lean {version}")
        with tempfile.TemporaryDirectory(prefix="abc-lean-spec-") as temporary:
            selected = [proof for name in options.module for proof in available[name]]
            replay(command, selected, Path(temporary), options.jobs)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
