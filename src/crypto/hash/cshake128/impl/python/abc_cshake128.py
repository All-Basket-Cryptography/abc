"""cshake128 public API."""

from src.internal.providers.sponge.python.keccak_profiles import BytesLike, cshake as _compute


def digest(message: BytesLike, name: BytesLike, custom: BytesLike, length: int) -> bytes:
    return _compute(168, message, name, custom, length)
