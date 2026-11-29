"""Byte-oriented hmac-sha3-384 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def authenticate(key: bytes, input: bytes) -> bytes:
    return _provider.run(12, key, input, b"", 0, 0)
