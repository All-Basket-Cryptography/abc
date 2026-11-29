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
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
        except OSError:
            pass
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


def toolchain_versions(languages):
    java = "java"
    if java_home := os.environ.get("ABC_JAVA_HOME"):
        java = str(Path(java_home) / "bin" / ("java.exe" if sys.platform == "win32" else "java"))
    jvm = [[java, "-version"]]
    kotlin = list(jvm)
    if kotlin_home := os.environ.get("ABC_KOTLIN_HOME"):
        kotlin.append([java, "-classpath", str(Path(kotlin_home) / "lib" / "*"),
                       "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-version"])
    commands = {
        "c": [["clang", "--version"]],
        "cpp": [[os.environ.get("CXX", "clang++"), "--version"]],
        "csharp": [[os.environ.get("ABC_DOTNET") or "dotnet", "--version"]],
        "go": [["go", "version"]],
        "java": jvm,
        "javascript": [["node", "--version"]],
        "kotlin": kotlin,
        "python": [[sys.executable, "--version"]],
        "rust": [["rustc", "+1.92.0", "--version"]],
        "swift": [["swift", "--version"]],
        "typescript": [["node", "--version"]],
    }
    versions = {}
    for language in languages:
        versions[language] = []
        directory = ROOT / "src/internal/providers/csharp" if language == "csharp" else ROOT
        for command in commands[language]:
            result = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=30, check=False)
            details = (result.stdout + result.stderr).splitlines()
            if details:
                versions[language].append(details[0])
    return versions


def run_benchmarks(description, benchmarks, fixture, size_column, sizes, workload):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--languages", nargs="+", choices=benchmarks)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    options.output.mkdir(parents=True)
    profiles = {line.split("|", 1)[0] for line in (ROOT / fixture).read_text().splitlines()
                if line and not line.startswith("#")}
    expected = {(profile, size) for profile in profiles for size in sizes}
    languages = list(dict.fromkeys(options.languages or [
        language for language in benchmarks if language != "swift" or sys.platform == "darwin"
    ]))
    rows = []
    commands = {}
    for language in languages:
        command = benchmarks[language]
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
        writer.writerow(("language", "profile", size_column, "repetitions", "ns_per_op", "mib_per_second"))
        writer.writerows(rows)
    report = {"platform": platform.platform(), "machine": platform.machine(), "processor": processor(),
              "workload": workload, "measurements": len(rows),
              "commands": commands, "toolchains": toolchain_versions(languages)}
    (options.output / "metadata.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run_benchmarks(__doc__, BENCHMARKS, FIXTURE, "input_bytes", GROUP_SIZES,
                   {"sizes": GROUP_SIZES, "output_bytes": 32})
