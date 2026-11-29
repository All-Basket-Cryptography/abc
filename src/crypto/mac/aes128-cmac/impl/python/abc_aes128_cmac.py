"""Byte-oriented aes128-cmac profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.aes-modes.python.aes_modes")


def authenticate(key: bytes, input: bytes) -> bytes:
    return _provider.seal(7, key, b"", input)
