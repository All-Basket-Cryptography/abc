"""Build signature-verification SDKs and run an independent .NET consumer."""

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
    parser.add_argument("--bench", "--benchmark", dest="bench", action="store_true")
    options = parser.parse_args()
    arguments = [str(options.vectors.resolve(strict=True))]
    if options.bench:
        arguments.append("--bench")
    with tempfile.TemporaryDirectory(prefix="abc-signature-verification-csharp-") as directory:
        work = Path(directory)
        artifacts = work / "artifacts"
        shutil.copyfile(PIN, work / "global.json")
        env = {**os.environ, "DOTNET_CLI_HOME": str(work), "DOTNET_NOLOGO": "1",
               "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "MSBUILDDISABLENODEREUSE": "1",
               "DOTNET_CLI_USE_MSBUILD_SERVER": "0"}
        command = [options.dotnet, "build", str(HERE / "tests/Consumer.csproj"), "--configuration", "Release",
                   "--artifacts-path", str(artifacts), "--disable-build-servers", "-m:1",
                   "--verbosity", "quiet", "-p:RestoreLockedMode=true"]
        if package := os.environ.get("ABC_BC_NUGET"):
            command.extend(("--source", str(Path(package).resolve(strict=True).parent)))
        result = subprocess.run(command, cwd=work, env=env, timeout=180, text=True,
                                stdout=subprocess.PIPE)
        if result.returncode or not options.bench:
            print(result.stdout, end="", flush=True)
        result.check_returncode()
        binary = artifacts / "bin/Consumer/release/Consumer.dll"
        subprocess.run([options.dotnet, str(binary), *arguments], cwd=work, env=env,
                       check=True, timeout=180)


if __name__ == "__main__":
    main()
