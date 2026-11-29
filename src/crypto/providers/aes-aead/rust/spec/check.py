"""Replay the fixed-profile AES AEAD model and audit its public theorems."""

import argparse
import json
import re
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path


MODEL = Path(__file__).with_name("AesAeadProfiles.lean")
AXIOMS = re.compile(
    r"^'Abc\.AesAeadProfiles\.([^']+)' "
    r"(?:depends on axioms:\s*\[([^\]]*)\]|does not depend on any axioms)$",
    re.M,
)
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}
THEOREMS = {
    "initial_width", "counter_width", "aad_empty_prefix", "aad_short_prefix",
    "aad_long_prefix", "aad_prefix_boundary", "block_count", "full_blocks_no_extra",
    "empty_aad_no_mac_blocks", "cbc_mac_aad_before_payload", "counter_header_differs_from_b0",
    "be24_roundtrip", "aad_long_prefix_decodes", "counter_index_injective", "ccm_payload_index",
    "ccm_payload_not_tag_counter", "ccm_ctr_width", "ccm_ctr_involutive", "open_seal_roundtrip",
    "open_wrong_tag", "open_success_full_tag", "oversized_payload_rejected", "oversized_aad_rejected",
    "gcm_96bit_j0_width", "gcm_single_call_counter_bound", "gcm_single_call_length_fields",
}
MUTATIONS = {
    "aad-threshold": (
        "else if length < 65280 then",
        "else if length < 65281 then",
        "aad_prefix_boundary",
    ),
    "use-tag-counter-for-payload": (
        "def payloadIndex (offset : Nat) : Nat := offset / 16 + 1",
        "def payloadIndex (offset : Nat) : Nat := offset / 16",
        "ccm_payload_index",
    ),
    "release-before-authentication": (
        "if maskedTag encrypt nonce aad plaintext = packet.tag then some plaintext else none",
        "some plaintext",
        "open_wrong_tag",
    ),
}


def replay(lean, path):
    result = subprocess.run(
        [lean, "-DwarningAsError=true", str(path)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8",
        timeout=120, check=False,
    )
    axioms = {
        theorem: [axiom.strip() for axiom in dependencies.split(",") if axiom.strip()]
        for theorem, dependencies in AXIOMS.findall(result.stdout)
    }
    return result, axioms


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", default="lean")
    parser.add_argument("--negative-controls", action="store_true")
    args = parser.parse_args()

    result, axioms = replay(args.lean, MODEL)
    if result.returncode or axioms.keys() != THEOREMS or any(
        set(dependencies) - ALLOWED for dependencies in axioms.values()
    ):
        raise SystemExit("Model or axiom audit failed:\n" + result.stdout)

    controls = {}
    if args.negative_controls:
        source = MODEL.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="abc-aes-aead-lean-") as directory:
            for name, (before, after, theorem) in MUTATIONS.items():
                if source.count(before) != 1:
                    raise SystemExit(f"Cannot isolate the {name} mutation")
                changed = Path(directory) / "AesAeadProfiles.lean"
                changed.write_text(source.replace(before, after), encoding="utf-8", newline="\n")
                result, dependencies = replay(args.lean, changed)
                if not result.returncode or "sorryAx" not in dependencies.get(theorem, ()):
                    raise SystemExit(f"Model did not reject {name} at {theorem}:\n" + result.stdout)
                controls[name] = theorem

    print(json.dumps({
        "status": "passed", "model_sha256": sha256(MODEL.read_bytes()).hexdigest(),
        "theorems": len(axioms), "axioms": dict(sorted(axioms.items())),
        "rejected_controls": controls,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
