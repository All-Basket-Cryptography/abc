"""onestep-hmac-sha256 public API."""

from importlib import import_module

_core = import_module("src.internal.providers.key-derivation.python.core")
BytesLike = _core.BytesLike


def derive(secret: BytesLike, info: BytesLike, salt: BytesLike, length: int) -> bytes:
    return _core.one_step_hmac("sha256", secret, info, salt, length)
