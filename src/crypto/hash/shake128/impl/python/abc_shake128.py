"""shake128 public API."""
from src.internal.providers.extended.python.core import digest as _digest


def digest(input: bytes, length: int) -> bytes:
    return _digest("shake128", input, length)
