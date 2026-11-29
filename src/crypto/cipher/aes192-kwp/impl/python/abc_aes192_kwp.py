"""Byte-oriented aes192-kwp profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.aes-modes.python.aes_modes")


def seal(key: bytes, context: bytes, input: bytes) -> bytes:
    return _provider.seal(17, key, context, input)

def open(key: bytes, context: bytes, input: bytes) -> bytes:
    return _provider.open(17, key, context, input)
