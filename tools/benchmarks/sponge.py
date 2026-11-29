"""Measure the sponge APIs with public input and retain the raw runner output."""

import argparse
import csv
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

from tools.compatibility.portfolio.extended import ROOT
from tools.compatibility.portfolio.sponge import BENCHMARKS, FIXTURE

GROUP_SIZES = (64, 4096, 65536)
GO_LINE = re.compile(r"^Benchmark\S+/([\w-]+)/(\d+)(?:-\d+)?\s+(\d+)\s+([\d.]+)\s+ns/op\b")


def measurements(language, output, profiles):
    per_operation = False
    for line in output.splitlines():
        if line == "profile,bytes,repetitions,ns_per_op":
            per_operation = True
        if language == "go":
            match = GO_LINE.match(line)
            if not match:
                continue
            profile, size, repetitions, duration = match.groups()
        elif "," in line:
            fields = line.split(",")
            if len(fields) != 4 or fields[0] not in profiles:
                continue
            profile, size, repetitions, duration = fields
        else:
            continue
        size, repetitions, duration = int(size), int(repetitions), float(duration)
        if repetitions <= 0 or not math.isfinite(duration) or duration <= 0:
            raise ValueError(f"{language} {profile}: invalid measurement {line!r}")
        ns_per_op = duration if per_operation or language == "go" else duration / repetitions
        yield (language, profile, size, repetitions, ns_per_op, size * 1e9 / (ns_per_op * 2**20))


def processor():
    name = platform.processor() or os.environ.get("PROCESSOR_IDENTIFIER")
    if sys.platform == "darwin":
        result = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], text=True,
                                capture_output=True, check=False)
        name = result.stdout.strip() or name
    if sys.platform.startswith("linux"):
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                name = line.split(":", 1)[1].strip()
                break
    return name or platform.machine()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--languages", nargs="+", choices=BENCHMARKS)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    options.output.mkdir(parents=True)
    profiles = {line.split("|", 1)[0] for line in (ROOT / FIXTURE).read_text().splitlines()
                if line and not line.startswith("#")}
    expected = {(profile, size) for profile in profiles for size in GROUP_SIZES}
    languages = list(dict.fromkeys(options.languages or [
        language for language in BENCHMARKS if language != "swift" or sys.platform == "darwin"
    ]))
    rows = []
    commands = {}
    for language in languages:
        command = BENCHMARKS[language]
        commands[language] = command
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=420, check=False)
        (options.output / f"{language}.log").write_text(result.stdout + result.stderr, encoding="utf-8")
        if result.returncode:
            raise SystemExit(f"Benchmark failed for {language}: {options.output / (language + '.log')}")
        measured = list(measurements(language, result.stdout, profiles))
        if len(measured) != len(expected) or {(row[1], row[2]) for row in measured} != expected:
            raise SystemExit(f"Incomplete performance measurements for {language}")
        rows.extend(measured)
        print(f"{language}: {len(measured)} measurements", flush=True)

    with (options.output / "results.csv").open("w", encoding="ascii", newline="") as result:
        writer = csv.writer(result)
        writer.writerow(("language", "profile", "input_bytes", "repetitions", "ns_per_op", "mib_per_second"))
        writer.writerows(rows)
    report = {"platform": platform.platform(), "machine": platform.machine(), "processor": processor(),
              "workload": {"sizes": GROUP_SIZES, "output_bytes": 32}, "measurements": len(rows),
              "commands": commands}
    (options.output / "metadata.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
