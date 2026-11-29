"""Replay the XChaCha construction and audit its theorem dependencies."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


MODEL = Path(__file__).resolve().with_name("XChaChaProfiles.lean")
CRYPTO = MODEL.parents[5] / "crypto"
STREAM = CRYPTO / "cipher/chacha20/spec"
AEAD = CRYPTO / "aead/chacha20-poly1305/spec"
IMPORTS = [STREAM / name for name in (
    "ChaCha20QuarterRound.lean", "ChaCha20Counter.lean", "ChaCha20Stream.lean",
)] + [AEAD / "ChaCha20Poly1305Rfc.lean"]
AXIOMS = re.compile(
    r"^'Abc\.Spec\.XChaCha\.([^']+)' "
    r"(?:depends on axioms:\s*\[([^\]]*)\]|does not depend on any axioms)$",
    re.M,
)
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}
THEOREMS = {
    "initial_key_layout", "initial_nonce_layout", "selected_lanes", "vectorRounds_refines",
    "executable_refines", "published_subkey", "ietf_nonce_prefix", "ietf_nonce_suffix",
    "nonce_tail_does_not_change_derived_key", "stream_counter_never_wraps", "final_counter_capacity",
    "raw_xor_twice", "raw_rejects_exhaustion", "api_packet_fits", "api_aead_lengths_fit_rfc",
    "seal_open_roundtrip", "wrong_tag_releases_nothing", "split_appended_tag", "combined_roundtrip",
    "combined_wrong_tag_releases_nothing", "combined_rejects_short_packet",
}
CONTROLS = {
    "wrong-round-count": (
        "published_subkey",
        ("def roundPairs : Nat := 10", "def roundPairs : Nat := 9"),
    ),
    "nonzero-ietf-nonce-prefix": (
        "ietf_nonce_prefix",
        ("if i.val < 4 then 0 else nonce", "if i.val < 4 then 1 else nonce"),
    ),
    "release-on-tag-failure": (
        "wrong_tag_releases_nothing",
        ("| .ok () => some opened.bytes\n    | .error _ => none",
         "| .ok () => some opened.bytes\n    | .error _ => some opened.bytes"),
    ),
}


def run_lean(lean, path, env, *flags):
    return subprocess.run(
        [lean, "-E", "hasSorry", *flags, path.name], cwd=path.parent, env=env,
        capture_output=True, encoding="utf-8", timeout=150, check=False,
    )


def replay(lean, path, env):
    result = run_lean(lean, path, env)
    dependencies = {
        theorem: [part.strip() for part in axioms.split(",") if part.strip()]
        for theorem, axioms in AXIOMS.findall(result.stdout)
    }
    return result, dependencies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", default="lean")
    parser.add_argument("--negative-controls", action="store_true")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="abc-xchacha-lean-") as directory:
        scratch = Path(directory)
        env = dict(os.environ, LEAN_PATH=str(scratch))
        for path in IMPORTS:
            result = run_lean(args.lean, path, env, "-o", str(scratch / (path.stem + ".olean")))
            if result.returncode:
                raise SystemExit(f"Could not build {path.name}:\n" + result.stdout + result.stderr)
        result, dependencies = replay(args.lean, MODEL, env)
        if result.returncode or dependencies.keys() != THEOREMS or any(
            set(axioms) - ALLOWED for axioms in dependencies.values()
        ):
            raise SystemExit("Proof replay or axiom audit failed:\n" + result.stdout + result.stderr)

        controls = {}
        if args.negative_controls:
            for name, (theorem, *replacements) in CONTROLS.items():
                changed = MODEL.read_text(encoding="utf-8")
                for before, after in replacements:
                    if changed.count(before) != 1:
                        raise SystemExit(f"Cannot isolate the {name} mutation")
                    changed = changed.replace(before, after)
                path = scratch / MODEL.name
                path.write_text(changed, encoding="utf-8", newline="\n")
                result, axioms = replay(args.lean, path, env)
                if result.returncode == 0 or "sorryAx" not in axioms.get(theorem, ()):
                    raise SystemExit(f"Expected {name} to fail at {theorem}:\n" + result.stdout + result.stderr)
                controls[name] = theorem

    print(json.dumps({
        "status": "passed", "theorems": len(dependencies), "axioms": dict(sorted(dependencies.items())),
        "rejected_controls": controls,
        "model_sha256": sha256(MODEL.read_bytes()).hexdigest(),
        "import_sha256": {path.stem: sha256(path.read_bytes()).hexdigest() for path in IMPORTS},
    }, sort_keys=True))


if __name__ == "__main__":
    main()
