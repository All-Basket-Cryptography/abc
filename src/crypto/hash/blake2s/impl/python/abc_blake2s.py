"""blake2s public API."""
from src.internal.providers.extended.python.core import digest as _digest


def digest(input: bytes) -> bytes:
    return _digest("blake2s", input)
