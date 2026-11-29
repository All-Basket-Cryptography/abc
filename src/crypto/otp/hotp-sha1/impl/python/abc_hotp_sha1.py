"""Byte-oriented hotp-sha1 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def generate(key: bytes, counter: int, digits: int) -> bytes:
    return _provider.run(13, key, b"", b"", counter, digits)
