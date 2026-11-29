"""Byte-oriented pbkdf2-hmac-sha1 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def derive(password: bytes, salt: bytes, iterations: int, length: int) -> bytes:
    return _provider.run(17, password, salt, b"", iterations, length)
