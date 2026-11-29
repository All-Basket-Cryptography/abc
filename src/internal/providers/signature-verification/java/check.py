"""Build signature-verification SDKs and run an independent Java or Kotlin consumer."""

import argparse
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
SUITE = HERE.parent
profile_sources = runpy.run_path(str(SUITE.parent / "profile_sources.py"))["profile_sources"]


def executable(jdk, name):
    binary = name + (".exe" if os.name == "nt" else "")
    return str(jdk.resolve() / "bin" / binary) if jdk else binary


def classpath(paths):
    return os.pathsep.join(map(str, paths))


def run(*command):
    subprocess.run(list(map(str, command)), check=True, timeout=180)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("java", "kotlin"), required=True)
    parser.add_argument("--vectors", type=Path, default=SUITE / "vectors.txt")
    parser.add_argument("--jdk", type=Path, default=os.environ.get("ABC_JAVA_HOME"))
    parser.add_argument("--kotlin-home", type=Path, default=os.environ.get("ABC_KOTLIN_HOME"))
    parser.add_argument("--bcprov", type=Path, default=os.environ.get("ABC_BCPROV_JAR"))
    parser.add_argument("--bench", "--benchmark", dest="bench", action="store_true")
    options = parser.parse_args()
    if options.bcprov is None:
        parser.error("Select the pinned BC 1.87 jar with --bcprov or ABC_BCPROV_JAR")
    if options.language == "kotlin" and options.kotlin_home is None:
        parser.error("Select Kotlin with --kotlin-home or ABC_KOTLIN_HOME")
    arguments = [options.vectors.resolve(strict=True)]
    if options.bench:
        arguments.append("--bench")
    provider = options.bcprov.resolve(strict=True)
    java = executable(options.jdk, "java")
    javac = (executable(options.jdk, "javac"), "--release", "17")
    jar = executable(options.jdk, "jar")
    with tempfile.TemporaryDirectory(prefix=f"abc-signature-verification-{options.language}-") as directory:
        work = Path(directory)
        classes = work / "library-classes"
        consumer = work / "consumer-classes"
        classes.mkdir()
        consumer.mkdir()
        core = HERE / "VerificationProvider.java"
        java_api = profile_sources(SUITE, "java") if options.language == "java" else []
        run(*javac, "-classpath", provider, "-d", classes, core, *java_api)
        library = work / "abc-signature-verification-jvm.jar"
        run(jar, "--create", "--file", library, "-C", classes, ".")
        run(*javac, "-d", consumer, HERE / "tests/Matrix.java")
        if options.language == "java":
            dependencies = classpath([provider, library, consumer])
            run(*javac, "-classpath", dependencies, "-d", consumer, HERE / "tests/Checks.java")
            run(java, "-classpath", dependencies, "Checks", *arguments)
        else:
            home = options.kotlin_home.resolve()
            stdlib = home / "lib/kotlin-stdlib.jar"
            compiler = (java, f"-Dkotlin.home={home}", "-classpath", home / "lib/*",
                        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-Xjdk-release=17",
                        "-no-stdlib", "-no-reflect")
            kotlin_library = work / "abc-signature-verification-kotlin.jar"
            run(*compiler, "-classpath", classpath([provider, library, stdlib]), "-d", kotlin_library,
                *profile_sources(SUITE, "kotlin"))
            dependencies = classpath([provider, library, kotlin_library, stdlib, consumer])
            run(*compiler, "-classpath", dependencies, "-d", consumer, SUITE / "kotlin/tests/Checks.kt")
            run(java, "-classpath", dependencies, "ChecksKt", *arguments)


if __name__ == "__main__":
    main()
