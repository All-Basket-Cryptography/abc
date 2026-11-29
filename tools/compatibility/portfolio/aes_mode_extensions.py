"""Replay and benchmark the public AES feedback, CBC-CS and GMAC profile SDKs."""

import argparse
import csv
import io
import json
from pathlib import Path
import platform
import subprocess
import sys

from .aes_modes import LANGUAGES, ROOT, run


PROVIDER = ROOT / "src/internal/providers/aes-mode-extensions"
VECTORS = PROVIDER / "vectors.txt"
FIELDS = ("profile", "operation", "workload_size", "repetitions", "elapsed_ns")
MODES = ("cfb8", "cfb128", "ofb", "cbc-cs1", "cbc-cs2", "cbc-cs3", "gmac")
BENCHMARKS = {
    (f"aes{bits}-{mode}", operation, size)
    for mode in MODES
    for bits in (128, 192, 256)
    for operation in (("authenticate", "verify") if mode == "gmac" else ("seal", "open"))
    for size in ((17, 257, 4097) if mode.startswith("cbc") else (16, 256, 4096))
}


def command(language, *, benchmark=False, ubsan=False):
    python = [sys.executable, "-B"]
    flag = ["--bench"] if benchmark else []
    if language in ("c", "cpp", "swift"):
        native = [*python, "-m", "tools.compatibility.portfolio.aes_mode_extensions_native",
                  "--language", language, "--vectors", str(VECTORS)]
        if benchmark:
            native.append("--benchmark")
        elif ubsan and language != "swift":
            native.append("--ubsan")
        return native
    if language in ("java", "kotlin"):
        return [*python, str(PROVIDER / "java/check.py"), "--language", language,
                "--vectors", str(VECTORS), *flag]
    if language == "csharp":
        return [*python, str(PROVIDER / "csharp/check.py"), "--vectors", str(VECTORS), *flag]
    if language in ("javascript", "typescript"):
        script = "javascript/check.mjs" if language == "javascript" else "typescript/check.mts"
        return ["node", str(PROVIDER / script), str(VECTORS), *flag]
    if language == "python":
        return [*python, str(PROVIDER / "python/check.py"), str(VECTORS), *flag]
    if language == "go":
        return ["go", "-C", "src/crypto", "run", "-mod=readonly",
                str(ROOT / "tools/compatibility/portfolio/go/aes_mode_extensions.go"), str(VECTORS), *flag]
    return ["cargo", "+1.92.0", "run", "--locked", "--release", "--manifest-path",
            str(PROVIDER / "rust/Cargo.toml"), "-p", "abc-aes-mode-extensions-vectors", "--",
            str(VECTORS), *flag]


def measurements(raw, language):
    reader = csv.DictReader(io.StringIO(raw))
    if reader.fieldnames != list(FIELDS):
        raise ValueError(f"{language}: invalid benchmark header")
    cases = set()
    rows = []
    for row in reader:
        size, repetitions, nanos = (int(row[field]) for field in FIELDS[2:])
        case = (row["profile"], row["operation"], size)
        if min(size, repetitions, nanos) <= 0 or case in cases:
            raise ValueError(f"{language}: invalid or duplicate benchmark measurement")
        rows.append({**row, "language": language, "ns_per_call": nanos / repetitions})
        cases.add(case)
    if cases != BENCHMARKS:
        raise ValueError(f"{language}: benchmark workloads are incomplete")
    return rows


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
                rows.extend(measurements(raw, language))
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
