"""Build a Java or Kotlin profile library and check it with a separate consumer."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
CRYPTO = HERE.parents[2]
PINNED = runpy.run_path(str(CRYPTO / "kdf/argon2id/impl/java/bc_provider.py"))
run = PINNED["run"]
classpath = PINNED["classpath"]
fingerprint = PINNED["fingerprint"]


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
    stdout, stderr = run([java, "-version"])
    java_version = stdout or stderr
    if not re.search(r'version "17(?:\.|")', java_version):
        raise ValueError(f"Expected JDK 17, got {java_version}")
    vectors = options.vectors.resolve()
    if not vectors.is_file():
        raise ValueError("Select the public conformance fixture with --vectors")
    vector_arguments = [str(vectors)]
    if options.profile:
        vector_arguments.append(options.profile)

    with tempfile.TemporaryDirectory(prefix="abc-extended-jvm-") as directory:
        work = Path(directory).resolve()
        provider = PINNED["provider_archive"](work, options.bcprov)
        library_jar = work / f"abc-extended-{options.language}.jar"
        dependencies = [provider]
        kotlin_version = None

        if options.language == "java":
            source = HERE / "src/org/allbasket/abc/extended/ExtendedCrypto.java"
            test = HERE / "tests/Checks.java"
            flags = [javac, "--release", "17", "-Xlint:all", "-Werror"]
            classes = work / "classes"
            classes.mkdir()
            consumer = work / "consumer"
            consumer.mkdir()
            run([*flags, "-classpath", classpath(dependencies), "-d", str(classes), str(source)])
            run([jar, "--create", "--file", str(library_jar), "--date", "2000-01-01T00:00:00Z",
                 "-C", str(classes), "."])
            run([*flags, "-classpath", classpath([library_jar, *dependencies]), "-d", str(consumer), str(test)])
            entry = "Checks"
        else:
            if options.kotlin_home is None:
                raise ValueError("Use --kotlin-home or ABC_KOTLIN_HOME to choose Kotlin 2.1.21")
            kotlin_home = options.kotlin_home.resolve()
            kotlin_lib = kotlin_home / "lib"
            dependencies.append(kotlin_lib / "kotlin-stdlib.jar")
            compiler = [java, f"-Dkotlin.home={kotlin_home}", "-cp", str(kotlin_lib / "*"),
                        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler"]
            stdout, stderr = run([*compiler, "-version"])
            kotlin_version = stdout or stderr
            if not re.search(r"\bkotlinc-jvm 2\.1\.21\b", kotlin_version):
                raise ValueError(f"Expected Kotlin 2.1.21, got {kotlin_version}")
            source = HERE.parent / "kotlin/src/ExtendedCrypto.kt"
            test = HERE.parent / "kotlin/tests/Checks.kt"
            flags = [*compiler, "-Xjdk-release=17", "-Werror", "-no-stdlib", "-no-reflect"]
            consumer = work / "consumer.jar"
            run([*flags, "-classpath", classpath(dependencies), "-d", str(library_jar), str(source)])
            run([*flags, "-classpath", classpath([library_jar, *dependencies]), "-d", str(consumer), str(test)])
            entry = "ChecksKt"

        stdout, _ = run([java, "-cp", classpath([library_jar, *dependencies, consumer]), entry, *vector_arguments],
                        cwd=work)
        count = int(stdout)
        report = {
            "status": "passed",
            "language": options.language,
            "vectors": count,
            "fixture_sha256": fingerprint(vectors),
            "jdk": java_version.splitlines()[0],
            "kotlin": kotlin_version.splitlines()[0] if kotlin_version else None,
            "provider": f'Bouncy Castle {PINNED["PIN"]["version"]} / SunJCE',
            "provider_sha256": fingerprint(provider),
            "source_sha256": fingerprint(source),
            "consumer_sha256": fingerprint(test),
        }
        print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
