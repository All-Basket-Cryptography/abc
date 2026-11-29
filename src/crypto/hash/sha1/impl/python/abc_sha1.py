"""Byte-oriented sha1 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def digest(input: bytes) -> bytes:
    return _provider.run(1, b"", input, b"", 0, 0)
