"""Restore the pinned C# AES AEAD library and replay vectors in a separate consumer."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile


HERE = Path(__file__).resolve().parent
PROVIDER = HERE.parents[1] / "csharp"
PINNED = runpy.run_path(str(PROVIDER / "check.py"))
digest = PINNED["digest"]
run = PINNED["run"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, default=HERE.parent / "vectors.txt")
    parser.add_argument("--profile", help="run only rows for this profile")
    parser.add_argument("--dotnet", default=os.environ.get("ABC_DOTNET") or "dotnet")
    parser.add_argument("--bc-nupkg", type=Path, default=os.environ.get("ABC_BC_NUGET"))
    options = parser.parse_args()

    vectors = options.vectors.resolve(strict=True)
    vector_arguments = [str(vectors)]
    if options.profile:
        vector_arguments.append(options.profile)

    with tempfile.TemporaryDirectory(prefix="abc-aes-aead-net-") as directory:
        work = Path(directory).resolve()
        feed = work / "feed"
        feed.mkdir()
        archive = feed / PINNED["BC_FILE"]
        PINNED["provider_archive"](options, archive)
        sdk_pin = PROVIDER / "global.json"
        shutil.copyfile(sdk_pin, work / "global.json")
        config = work / "NuGet.Config"
        config.write_text("<configuration><packageSources><clear/></packageSources></configuration>\n",
                          encoding="utf-8")

        sdk = work / "sdk"
        sdk.mkdir()
        source = HERE / "AesAead.cs"
        for path in (source, HERE / "Abc.Cryptography.Aead.csproj", HERE / "packages.lock.json"):
            shutil.copyfile(path, sdk / path.name)
        shutil.copytree(HERE / "tests", sdk / "tests", ignore=shutil.ignore_patterns("bin", "obj"))
        consumer = sdk / "tests/Consumer.csproj"
        env = {**os.environ, "DOTNET_CLI_HOME": str(work), "DOTNET_NOLOGO": "1",
               "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "NUGET_PACKAGES": str(work / "packages"),
               "MSBUILDDISABLENODEREUSE": "1", "DOTNET_CLI_USE_MSBUILD_SERVER": "0"}

        def dotnet(*args):
            return run([options.dotnet, *map(str, args)], cwd=work, env=env)

        version = dotnet("--version")
        pin = json.loads(sdk_pin.read_text(encoding="utf-8"))["sdk"]["version"]
        if version != pin:
            raise ValueError(f"Expected .NET SDK {pin}, got {version}")

        flags = ("--disable-build-servers", "-m:1")
        dotnet("restore", consumer, "--configfile", config, "--source", feed, "--locked-mode", *flags)
        bin_dir = work / "bin"
        dotnet("build", consumer, "--no-restore", "-c", "Release", "-o", bin_dir, *flags)
        count, boundaries = map(int, dotnet(bin_dir / "Consumer.dll", *vector_arguments).split())
        print(json.dumps({
            "status": "passed",
            "language": "csharp",
            "vectors": count,
            "boundary_checks": boundaries,
            "fixture_sha256": digest(vectors),
            "dotnet": version,
            "provider": f'Bouncy Castle {PINNED["PIN"]["version"]} CCM / .NET platform GCM',
            "provider_sha256": digest(archive),
            "source_sha256": digest(source),
            "consumer_sha256": digest(HERE / "tests/Program.cs"),
        }, sort_keys=True))


if __name__ == "__main__":
    main()
