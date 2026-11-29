"""Replay and benchmark the fixed RSA and ECDSA verification SDKs."""

import argparse
import csv
import json
import platform
from pathlib import Path
import subprocess
import sys

from .aes_modes import LANGUAGES, ROOT, run
from .interop import FIELDS, measurements


PROVIDER = ROOT / "src/internal/providers/signature-verification"
VECTORS = PROVIDER / "vectors.txt"


def command(language, *, benchmark=False, ubsan=False):
    python = [sys.executable, "-B"]
    flag = ["--bench"] if benchmark else []
    if language in ("c", "cpp", "swift"):
        native = [*python, "-m", "tools.compatibility.portfolio.signature_verification_native",
                  "--language", language, "--vectors", str(VECTORS)]
        if benchmark:
            native.append("--benchmark")
        elif ubsan and language != "swift":
            native.append("--ubsan")
        return native
    if language in ("java", "kotlin"):
        return [*python, str(PROVIDER / "java/check.py"), "--language", language, *flag]
    if language == "csharp":
        return [*python, str(PROVIDER / "csharp/check.py"), *flag]
    if language in ("javascript", "typescript"):
        script = "javascript/check.mjs" if language == "javascript" else "typescript/check.mts"
        return ["node", str(PROVIDER / script), str(VECTORS), *flag]
    if language == "python":
        return [*python, str(PROVIDER / "python/check.py"), str(VECTORS), *flag]
    if language == "go":
        return ["go", "-C", "src/crypto", "run", "-mod=readonly",
                str(ROOT / "tools/compatibility/portfolio/go/signature_verification.go"),
                str(VECTORS), *flag]
    return ["cargo", "+1.92.0", "run", "--locked", "--release", "--manifest-path",
            str(PROVIDER / "rust/Cargo.toml"), "-p", "abc-signature-verification-vectors", "--",
            str(VECTORS), *flag]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--languages", nargs="+", choices=LANGUAGES, default=LANGUAGES)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bench", action="store_true")
    parser.add_argument("--ubsan", action="store_true", help="instrument C and C++ conformance")
    options = parser.parse_args()

    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = {}
    rows = []
    for language in dict.fromkeys(options.languages):
        state = {"conformance": "pending", "benchmark": "requested" if options.bench else "skipped"}
        results[language] = state
        stage = "conformance"
        try:
            run(command(language, ubsan=options.ubsan), output / f"{language}.log")
            state["conformance"] = "passed"
            if options.bench:
                stage = "benchmark"
                raw = run(command(language, benchmark=True), output / f"{language}-benchmark.log")
                lane = measurements(raw, language)
                if {int(row["workload_size"]) for row in lane} != {16, 256, 4096}:
                    raise ValueError(f"{language} reported unexpected workload lengths")
                rows.extend(lane)
                state["benchmark"] = "passed"
            print(f"{language}: passed", flush=True)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            state[stage] = "failed"
            state["error"] = str(error)
            print(f"{language}: {error}", file=sys.stderr, flush=True)
    if rows:
        with (output / "benchmarks.csv").open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=("language", *FIELDS, "ns_per_call"))
            writer.writeheader()
            writer.writerows(rows)
    report = {"platform": platform.platform(), "architecture": platform.machine(), "languages": results}
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(any("error" in result for result in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
