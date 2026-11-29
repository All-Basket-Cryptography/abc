"""Byte-oriented hmac-sha224 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def authenticate(key: bytes, input: bytes) -> bytes:
    return _provider.run(8, key, input, b"", 0, 0)
