"""x963kdf-sha3-256 public API."""

from importlib import import_module

_core = import_module("src.internal.providers.key-derivation.python.core")
BytesLike = _core.BytesLike


def derive(secret: BytesLike, info: BytesLike, length: int) -> bytes:
    return _core.x963("sha3_256", secret, info, length)
