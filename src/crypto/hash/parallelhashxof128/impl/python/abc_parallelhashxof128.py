"""parallelhashxof128 public API."""

from src.internal.providers.sponge.python.keccak_profiles import BytesLike, parallelhash as _compute


def digest(message: BytesLike, block_size: int, custom: BytesLike, length: int) -> bytes:
    return _compute(168, True, message, block_size, custom, length)
