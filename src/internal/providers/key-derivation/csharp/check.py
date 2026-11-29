"""Build the .NET KDF APIs and run an independent C# consumer."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
PIN = HERE.parents[1] / "csharp/global.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, default=HERE.parent / "vectors.txt")
    parser.add_argument("--dotnet", default=os.environ.get("ABC_DOTNET") or "dotnet")
    parser.add_argument("--benchmark", action="store_true")
    options = parser.parse_args()
    argument = "--benchmark" if options.benchmark else str(options.vectors.resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="abc-key-derivation-csharp-") as directory:
        work = Path(directory)
        artifacts = work / "artifacts"
        shutil.copyfile(PIN, work / "global.json")
        project = HERE / "tests/Consumer.csproj"
        env = {**os.environ, "DOTNET_CLI_HOME": str(work), "DOTNET_NOLOGO": "1",
               "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "MSBUILDDISABLENODEREUSE": "1",
               "DOTNET_CLI_USE_MSBUILD_SERVER": "0"}
        result = subprocess.run(
            [options.dotnet, "build", str(project), "--configuration", "Release",
             "--artifacts-path", str(artifacts), "--disable-build-servers", "-m:1",
             "--verbosity", "quiet"],
            cwd=work, env=env, timeout=180, text=True, stdout=subprocess.PIPE,
        )
        if result.returncode or not options.benchmark:
            print(result.stdout, end="", flush=True)
        result.check_returncode()
        binary = artifacts / "bin/Consumer/release/Consumer.dll"
        subprocess.run([options.dotnet, str(binary), argument], cwd=work, env=env,
                       check=True, timeout=180)


if __name__ == "__main__":
    main()
