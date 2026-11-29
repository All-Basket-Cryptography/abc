"""Byte-oriented aes192-ctr profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.aes-modes.python.aes_modes")


def seal(key: bytes, context: bytes, input: bytes) -> bytes:
    return _provider.seal(5, key, context, input)

def open(key: bytes, context: bytes, input: bytes) -> bytes:
    return _provider.open(5, key, context, input)
