"""ascon-hash256 public API."""

from src.internal.providers.sponge.python.ascon import BytesLike, ascon_hash256 as _compute


def digest(message: BytesLike) -> bytes:
    return _compute(message)
