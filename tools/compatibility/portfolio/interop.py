"""Replay and benchmark the 20 interoperability SDK profiles."""

import argparse
import csv
import io
import json
import platform
from pathlib import Path
import subprocess
import sys

from .aes_modes import LANGUAGES, ROOT, run


PROVIDER = ROOT / "src/internal/providers/interop"
VECTORS = PROVIDER / "vectors.txt"
FIELDS = ("profile", "workload_size", "repetitions", "elapsed_ns")


def command(language, *, benchmark=False, ubsan=False):
    python = [sys.executable, "-B"]
    flag = ["--bench"] if benchmark else []
    if language in ("c", "cpp", "swift"):
        native = [*python, "-m", "tools.compatibility.portfolio.interop_native", "--language", language,
                  "--vectors", str(VECTORS)]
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
    argument = "--bench" if benchmark else str(VECTORS)
    if language == "go":
        return ["go", "-C", "src/crypto", "run", "-mod=readonly",
                str(ROOT / "tools/compatibility/portfolio/go/interop.go"), argument]
    return ["cargo", "+1.92.0", "run", "--locked", "--release", "--manifest-path",
            str(PROVIDER / "rust/Cargo.toml"), "-p", "abc-interop-vectors", "--", argument]


def measurements(text, language):
    rows = []
    for row in csv.DictReader(io.StringIO(text)):
        if not all(field in row for field in FIELDS):
            raise ValueError(f"{language} reported invalid benchmark data")
        size, repetitions, elapsed = (int(row[field]) for field in FIELDS[1:])
        if min(size, repetitions, elapsed) <= 0:
            raise ValueError(f"{language} reported a nonpositive benchmark measurement")
        rows.append({**row, "language": language, "ns_per_call": elapsed / repetitions})
    profiles = {}
    for row in rows:
        profiles.setdefault(row["profile"], set()).add(int(row["workload_size"]))
    if len(rows) != 60 or len(profiles) != 20 or any(len(sizes) != 3 for sizes in profiles.values()):
        raise ValueError(f"{language} did not report three measurements per profile")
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
