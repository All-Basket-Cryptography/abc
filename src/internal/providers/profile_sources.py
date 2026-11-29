"""Locate the algorithm-owned facades for a shared provider build."""

from pathlib import Path
from shutil import copyfile
import tomllib


SRC = Path(__file__).resolve().parents[2]
CRYPTO = SRC / "crypto"


def profile_sources(suite: Path, language: str) -> list[Path]:
    extension = {"java": "java", "kotlin": "kt", "csharp": "cs"}[language]
    manifest = suite / language / "module.toml"
    with manifest.open("rb") as source:
        owned = [SRC.parent / name for name in tomllib.load(source)["owned_paths"]]
    return sorted(
        source
        for directory in owned
        if directory.is_relative_to(CRYPTO)
        for source in directory.glob(f"*.{extension}")
    )


def stage_csharp_sources(suite: Path, destination: Path) -> None:
    for source in profile_sources(suite, "csharp"):
        target = destination / source.relative_to(SRC)
        target.parent.mkdir(parents=True, exist_ok=True)
        copyfile(source, target)
