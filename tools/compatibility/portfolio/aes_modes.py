"""Build and exercise the AES mode SDKs from the repository root."""

import argparse
import csv
import io
import json
import platform
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[3]
PROVIDER = ROOT / "src/internal/providers/aes-modes"
VECTORS = PROVIDER / "vectors.txt"
LANGUAGES = ("c", "cpp", "csharp", "go", "java", "javascript", "kotlin", "python", "rust", "swift", "typescript")
CSV_FIELDS = ("profile", "payload_bytes", "repetitions", "elapsed_ns")


def commands(language, *, bench, ubsan):
    python = [sys.executable, "-B"]
    benchmark = ["--bench"] if bench else []
    if language in ("c", "cpp", "swift"):
        command = python + ["-m", "tools.compatibility.portfolio.aes_modes_native", "--language", language]
        if bench:
            command.append("--benchmark")
        if ubsan and language != "swift" and not bench:
            command.append("--ubsan")
        return command
    if language in ("java", "kotlin"):
        return [*python, str(PROVIDER / "java/check.py"), "--language", language, *benchmark]
    if language == "csharp":
        return [*python, str(PROVIDER / "csharp/check.py"), *benchmark]
    if language in ("javascript", "typescript"):
        script = "javascript/check.mjs" if language == "javascript" else "typescript/check.mts"
        return ["node", str(PROVIDER / script), str(VECTORS), *benchmark]
    if language == "python":
        return [*python, str(PROVIDER / "python/check.py"), str(VECTORS), *benchmark]
    if language == "go":
        return ["go", "-C", "src/crypto", "run", str(ROOT / "tools/compatibility/portfolio/go/aes_modes.go"),
                "--bench" if bench else str(VECTORS)]
    return ["cargo", "+1.92.0", "run", "--locked", "--release", "--manifest-path",
            str(PROVIDER / "rust/Cargo.toml"), "-p", "abc-aes-modes-vectors", "--",
            "--bench" if bench else str(VECTORS)]


def run(command, log):
    with log.open("w", encoding="utf-8") as diagnostics:
        result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=diagnostics,
                                encoding="utf-8", errors="replace", timeout=600)
        if result.stdout:
            diagnostics.write(result.stdout)
    if result.returncode:
        raise RuntimeError(f"exit {result.returncode}. See {log}")
    return result.stdout


def benchmark_rows(text, language):
    rows = []
    for row in csv.DictReader(io.StringIO(text)):
        if not all(field in row for field in CSV_FIELDS):
            raise ValueError(f"{language} did not report benchmark measurements")
        if any(int(row[field]) <= 0 for field in CSV_FIELDS[1:]):
            raise ValueError(f"{language} reported a non-positive benchmark measurement")
        rows.append({**row, "language": language, "ns_per_call": int(row["elapsed_ns"]) / int(row["repetitions"])})
    pairs = {(row["profile"], int(row["payload_bytes"])) for row in rows}
    if len(rows) != 60 or len(pairs) != 60 or {size for _, size in pairs} != {16, 256, 4096}:
        raise ValueError(f"{language} did not report all three measurements for 20 profiles")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--languages", nargs="+", choices=LANGUAGES, default=LANGUAGES)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bench", action="store_true")
    parser.add_argument("--ubsan", action="store_true", help="instrument C and C++ vector replay")
    options = parser.parse_args()
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    results = {}
    for language in dict.fromkeys(options.languages):
        results[language] = {"conformance": "pending", "benchmark": "requested" if options.bench else "skipped"}
        try:
            run(commands(language, bench=False, ubsan=options.ubsan), output / f"{language}.log")
            results[language]["conformance"] = "passed"
            if options.bench:
                raw = run(commands(language, bench=True, ubsan=False), output / f"{language}-benchmark.log")
                rows.extend(benchmark_rows(raw, language))
                results[language]["benchmark"] = "passed"
            print(f"{language}: passed", flush=True)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            stage = "benchmark" if results[language]["conformance"] == "passed" else "conformance"
            results[language][stage] = "failed"
            results[language]["error"] = str(error)
            print(f"{language}: {error}", file=sys.stderr)
    if rows:
        with (output / "benchmarks.csv").open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=("language", *CSV_FIELDS, "ns_per_call"))
            writer.writeheader()
            writer.writerows(rows)
    report = {"platform": platform.platform(), "architecture": platform.machine(), "languages": results}
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(any("error" in result for result in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
