"""Byte-oriented hmac-sha512-256 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def authenticate(key: bytes, input: bytes) -> bytes:
    return _provider.run(10, key, input, b"", 0, 0)
