"""Build each JVM AES AEAD library and replay vectors in its separately compiled consumer."""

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


def compile_java(work, sources, consumer_source, dependencies, javac, jar):
    sdk = work / "abc-aes-aead-java.jar"
    classes = work / "classes"
    consumer = work / "consumer"
    classes.mkdir()
    consumer.mkdir()
    flags = [javac, "--release", "17"]
    run([*flags, "-classpath", classpath(dependencies), "-d", str(classes), *map(str, sources)])
    run([jar, "--create", "--file", str(sdk), "--date", "2000-01-01T00:00:00Z",
         "-C", str(classes), "."])
    run([*flags, "-classpath", classpath([sdk, *dependencies]), "-d", str(consumer), str(consumer_source)])
    return [sdk, *dependencies, consumer]


def compile_kotlin(work, sources, consumer_source, dependencies, java, kotlin_home):
    if kotlin_home is None:
        raise ValueError("Select Kotlin 2.1.21 with --kotlin-home or ABC_KOTLIN_HOME")
    kotlin_home = kotlin_home.resolve()
    runtime = kotlin_home / "lib"
    dependencies = [*dependencies, runtime / "kotlin-stdlib.jar"]
    compiler = [java, f"-Dkotlin.home={kotlin_home}", "-cp", str(runtime / "*"),
                "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler"]
    flags = [*compiler, "-Xjdk-release=17", "-no-stdlib", "-no-reflect"]
    sdk = work / "abc-aes-aead-kotlin.jar"
    consumer = work / "consumer.jar"
    run([*flags, "-classpath", classpath(dependencies), "-d", str(sdk), *map(str, sources)])
    run([*flags, "-classpath", classpath([sdk, *dependencies]), "-d", str(consumer), str(consumer_source)])
    return [sdk, *dependencies, consumer]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("java", "kotlin"), required=True)
    parser.add_argument("--vectors", type=Path, default=HERE.parent / "vectors.txt")
    parser.add_argument("--profile", help="run only rows for this profile")
    parser.add_argument("--bcprov", type=Path, default=os.environ.get("ABC_BCPROV_JAR"))
    parser.add_argument("--jdk", type=Path, default=os.environ.get("ABC_JAVA_HOME"))
    parser.add_argument("--kotlin-home", type=Path, default=os.environ.get("ABC_KOTLIN_HOME"))
    options = parser.parse_args()

    java, javac, jar = (PINNED["executable"](options.jdk, name) for name in ("java", "javac", "jar"))
    vectors = options.vectors.resolve(strict=True)
    vector_arguments = [str(vectors)]
    if options.profile:
        vector_arguments.append(options.profile)

    with tempfile.TemporaryDirectory(prefix="abc-aes-aead-jvm-") as directory:
        work = Path(directory).resolve()
        provider = PINNED["provider_archive"](work, options.bcprov)
        facades = profile_sources(HERE.parent, options.language)
        if options.language == "java":
            source = HERE / "src/org/allbasket/abc/aesaead/AesAead.java"
            consumer = HERE / "tests/Checks.java"
            jars = compile_java(work, [source, *facades], consumer, [provider], javac, jar)
            entry = "Checks"
        else:
            source = HERE.parent / "kotlin/src/AesAead.kt"
            consumer = HERE.parent / "kotlin/tests/Checks.kt"
            jars = compile_kotlin(work, [source, *facades], consumer, [provider], java, options.kotlin_home)
            entry = "ChecksKt"
        stdout, _ = run([java, "-cp", classpath(jars), entry, *vector_arguments], cwd=work)
        print(json.dumps({
            "status": "passed",
            "language": options.language,
            "consumer_output": stdout,
            "provider": f'Bouncy Castle {PINNED["PIN"]["version"]} CCM / SunJCE GCM',
        }, sort_keys=True))


if __name__ == "__main__":
    main()
