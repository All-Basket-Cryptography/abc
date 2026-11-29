"""ascon-xof128 public API."""

from src.internal.providers.sponge.python.ascon import BytesLike, ascon_xof128 as _compute


def digest(message: BytesLike, length: int) -> bytes:
    return _compute(message, length)
