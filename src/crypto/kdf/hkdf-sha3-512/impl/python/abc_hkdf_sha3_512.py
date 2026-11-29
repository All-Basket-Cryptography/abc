"""Byte-oriented hkdf-sha3-512 profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.interop.python.interop")


def derive(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return _provider.run(19, ikm, salt, info, 0, length)
