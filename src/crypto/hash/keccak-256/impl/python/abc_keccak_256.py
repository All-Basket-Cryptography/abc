"""Byte-oriented keccak-256 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def digest(input: bytes) -> bytes:
    return _provider.run(4, b"", input, b"", 0, 0)
