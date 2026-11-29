"""AES256-CFB128 public profile."""

from importlib import import_module

_provider = import_module("src.internal.providers.aes-mode-extensions.python.aes_mode_extensions")


def seal(key: bytes, iv: bytes, input: bytes) -> bytes:
    return _provider.seal(6, key, iv, input)


def open(key: bytes, iv: bytes, input: bytes) -> bytes:
    return _provider.open(6, key, iv, input)
