"""Build a pinned JVM XChaCha SDK and run its separately compiled consumer."""

import argparse
import json
import os
from pathlib import Path
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
PINNED = runpy.run_path(str(HERE.parents[3] / "crypto/kdf/argon2id/impl/java/bc_provider.py"))
run = PINNED["run"]
classpath = PINNED["classpath"]
profile_sources = runpy.run_path(str(HERE.parents[1] / "profile_sources.py"))["profile_sources"]


def compile_java(work, sources, consumer, provider, javac, jar):
    sdk = work / "abc-xchacha-java.jar"
    classes = work / "classes"
    tests = work / "tests"
    classes.mkdir()
    tests.mkdir()
    flags = [javac, "--release", "17"]
    run([*flags, "-cp", str(provider), "-d", str(classes), *map(str, sources)])
    run([jar, "--create", "--file", str(sdk), "--date", "2000-01-01T00:00:00Z", "-C", str(classes), "."])
    run([*flags, "-cp", classpath([sdk, provider]), "-d", str(tests), str(consumer)])
    return [sdk, provider, tests]


def compile_kotlin(work, sources, consumer, provider, java, kotlin_home):
    if kotlin_home is None:
        raise ValueError("Select Kotlin 2.1.21 with --kotlin-home or ABC_KOTLIN_HOME")
    kotlin_home = kotlin_home.resolve()
    runtime = kotlin_home / "lib"
    dependencies = [provider, runtime / "kotlin-stdlib.jar"]
    compiler = [java, f"-Dkotlin.home={kotlin_home}", "-cp", str(runtime / "*"),
                "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler"]
    flags = [*compiler, "-Xjdk-release=17", "-no-stdlib", "-no-reflect"]
    sdk = work / "abc-xchacha-kotlin.jar"
    tests = work / "tests.jar"
    run([*flags, "-cp", classpath(dependencies), "-d", str(sdk), *map(str, sources)])
    run([*flags, "-cp", classpath([sdk, *dependencies]), "-d", str(tests), str(consumer)])
    return [sdk, *dependencies, tests]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("java", "kotlin"), required=True)
    parser.add_argument("--vectors", type=Path, default=HERE.parent / "vectors.txt")
    parser.add_argument("--profile", choices=("xchacha20", "xchacha20-poly1305"))
    parser.add_argument("--bcprov", type=Path, default=os.environ.get("ABC_BCPROV_JAR"))
    parser.add_argument("--jdk", type=Path, default=os.environ.get("ABC_JAVA_HOME"))
    parser.add_argument("--kotlin-home", type=Path, default=os.environ.get("ABC_KOTLIN_HOME"))
    options = parser.parse_args()

    java, javac, jar = (PINNED["executable"](options.jdk, name) for name in ("java", "javac", "jar"))
    vectors = options.vectors.resolve(strict=True)
    arguments = [str(vectors)]
    if options.profile:
        arguments.append(options.profile)

    with tempfile.TemporaryDirectory(prefix="abc-xchacha-jvm-") as directory:
        work = Path(directory).resolve()
        provider = PINNED["provider_archive"](work, options.bcprov)
        facades = profile_sources(HERE.parent, options.language)
        if options.language == "java":
            source = HERE / "src/org/allbasket/abc/xchacha/XChaCha.java"
            consumer = HERE / "tests/Checks.java"
            jars = compile_java(work, [source, *facades], consumer, provider, javac, jar)
            entry = "Checks"
        else:
            source = HERE.parent / "kotlin/src/XChaCha.kt"
            consumer = HERE.parent / "kotlin/tests/Checks.kt"
            jars = compile_kotlin(work, [source, *facades], consumer, provider, java, options.kotlin_home)
            entry = "ChecksKt"
        stdout, _ = run([java, "-cp", classpath(jars), entry, *arguments], cwd=work)
        print(json.dumps({
            "status": "passed",
            "language": options.language,
            "consumer_output": stdout,
            "provider": f'Bouncy Castle {PINNED["PIN"]["version"]}',
        }, sort_keys=True))


if __name__ == "__main__":
    main()
