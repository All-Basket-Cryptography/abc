"""tls13-expand-label-sha256 public API."""

from importlib import import_module

_core = import_module("src.internal.providers.key-derivation.python.core")
BytesLike = _core.BytesLike


def derive(secret: BytesLike, label: BytesLike, context: BytesLike, length: int) -> bytes:
    return _core.tls_expand_label("sha256", secret, label, context, length)
