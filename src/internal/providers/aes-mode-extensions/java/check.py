"""Build the shared AES provider and run a Java or Kotlin public SDK consumer."""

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


def classpath(*paths):
    return os.pathsep.join(map(str, paths))


def run(*command):
    subprocess.run(list(map(str, command)), check=True, timeout=180)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("java", "kotlin"), required=True)
    parser.add_argument("--vectors", type=Path, default=SUITE / "vectors.txt")
    parser.add_argument("--jdk", type=Path, default=os.environ.get("ABC_JAVA_HOME"))
    parser.add_argument("--kotlin-home", type=Path, default=os.environ.get("ABC_KOTLIN_HOME"))
    parser.add_argument("--bench", action="store_true")
    options = parser.parse_args()
    arguments = [options.vectors.resolve(strict=True)]
    if options.bench:
        arguments.append("--bench")
    java = executable(options.jdk, "java")
    javac = (executable(options.jdk, "javac"), "--release", "17")
    jar = executable(options.jdk, "jar")

    with tempfile.TemporaryDirectory(prefix=f"abc-aes-extensions-{options.language}-") as directory:
        work = Path(directory)
        classes = work / "classes"
        consumer = work / "consumer"
        classes.mkdir()
        consumer.mkdir()
        api = profile_sources(SUITE, "java") if options.language == "java" else ()
        run(*javac, "-d", classes, HERE / "AesModeExtensionsProvider.java", *api)
        library = work / "abc-aes-mode-extensions-jvm.jar"
        run(jar, "--create", "--file", library, "-C", classes, ".")
        run(*javac, "-d", consumer, HERE / "tests/Matrix.java")

        if options.language == "java":
            dependencies = classpath(library, consumer)
            run(*javac, "-classpath", dependencies, "-d", consumer, HERE / "tests/Checks.java")
            run(java, "-classpath", dependencies, "Checks", *arguments)
        else:
            if options.kotlin_home is None:
                parser.error("select Kotlin with --kotlin-home or ABC_KOTLIN_HOME")
            home = options.kotlin_home.resolve()
            stdlib = home / "lib/kotlin-stdlib.jar"
            compiler = (java, f"-Dkotlin.home={home}", "-classpath", home / "lib/*",
                        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-Xjdk-release=17",
                        "-no-stdlib", "-no-reflect")
            kotlin_library = work / "abc-aes-mode-extensions-kotlin.jar"
            run(*compiler, "-classpath", classpath(library, stdlib), "-d", kotlin_library,
                *profile_sources(SUITE, "kotlin"))
            dependencies = classpath(library, kotlin_library, stdlib, consumer)
            run(*compiler, "-classpath", dependencies, "-d", consumer, SUITE / "kotlin/tests/Checks.kt")
            run(java, "-classpath", dependencies, "ChecksKt", *arguments)


if __name__ == "__main__":
    main()
