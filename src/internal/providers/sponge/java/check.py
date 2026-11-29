"""Build the native JVM sponge APIs and run an independent language consumer."""

import argparse
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
CRYPTO = HERE.parents[3] / "crypto"
KECCAK = CRYPTO / "hash/keccak-p1600/impl"
profile_sources = runpy.run_path(str(HERE.parents[1] / "profile_sources.py"))["profile_sources"]


def executable(jdk, name):
    binary = name + (".exe" if os.name == "nt" else "")
    return str(jdk.resolve() / "bin" / binary) if jdk else binary


def classpath(files):
    return os.pathsep.join(map(str, files))


def run(*command):
    subprocess.run(list(map(str, command)), check=True, timeout=180)


def java_library(work, options, jar):
    classes = work / "classes"
    classes.mkdir()
    javac = executable(options.jdk, "javac")
    flags = (javac, "--release", "17")
    here = HERE
    sources = [*KECCAK.joinpath("java/src").rglob("*.java"), *here.glob("*.java"),
               *profile_sources(HERE.parent, "java")]
    run(*flags, "-d", classes, *sources)
    run(executable(options.jdk, "jar"), "--create", "--file", jar, "-C", classes, ".")
    consumer = work / "consumer"
    consumer.mkdir()
    run(*flags, "-classpath", jar, "-d", consumer, here / "tests/Checks.java")
    return classpath([jar, consumer]), "Checks"


def kotlin_library(work, options, jar, java):
    if options.kotlin_home is None:
        raise ValueError("Select Kotlin 2.1.21 using --kotlin-home or ABC_KOTLIN_HOME")
    home = options.kotlin_home.resolve()
    runtime = home / "lib"
    stdlib = runtime / "kotlin-stdlib.jar"
    compiler = (java, f"-Dkotlin.home={home}", "-classpath", runtime / "*",
                "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    flags = (*compiler, "-Xjdk-release=17", "-no-stdlib", "-no-reflect")
    here = HERE.parent / "kotlin"
    sources = [KECCAK / "kotlin/src/KeccakSponge.kt", *here.glob("*.kt"),
               *profile_sources(HERE.parent, "kotlin")]
    run(*flags, "-classpath", stdlib, "-d", jar, *sources)
    consumer = work / "consumer.jar"
    run(*flags, "-classpath", classpath([jar, stdlib]), "-d", consumer, here / "tests/Checks.kt")
    return classpath([jar, stdlib, consumer]), "ChecksKt"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("java", "kotlin"), required=True)
    parser.add_argument("--vectors", type=Path, default=HERE.parent / "vectors.txt")
    parser.add_argument("--jdk", type=Path, default=os.environ.get("ABC_JAVA_HOME"))
    parser.add_argument("--kotlin-home", type=Path, default=os.environ.get("ABC_KOTLIN_HOME"))
    parser.add_argument("--benchmark", action="store_true")
    options = parser.parse_args()
    java = executable(options.jdk, "java")
    argument = "--benchmark" if options.benchmark else options.vectors.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix=f"abc-sponge-{options.language}-") as directory:
        work = Path(directory)
        jar = work / f"abc-sponge-{options.language}.jar"
        if options.language == "java":
            class_path, entry = java_library(work, options, jar)
        else:
            class_path, entry = kotlin_library(work, options, jar, java)
        run(java, "-classpath", class_path, entry, argument)


if __name__ == "__main__":
    main()
