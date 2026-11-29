"""Measure one-shot key derivation at 32, 64, and 1,024 output bytes."""

from tools.benchmarks.sponge import run_benchmarks
from tools.compatibility.portfolio.key_derivation import BENCHMARKS, FIXTURE

SIZES = (32, 64, 1024)


if __name__ == "__main__":
    run_benchmarks(__doc__, BENCHMARKS, FIXTURE, "output_bytes", SIZES, {"output_bytes": SIZES})
