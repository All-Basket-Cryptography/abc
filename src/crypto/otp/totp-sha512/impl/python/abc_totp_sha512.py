"""Byte-oriented totp-sha512 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def generate(key: bytes, unixSeconds: int, digits: int) -> bytes:
    return _provider.run(16, key, b"", b"", unixSeconds, digits)
