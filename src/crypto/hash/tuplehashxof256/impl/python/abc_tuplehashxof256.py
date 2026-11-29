"""tuplehashxof256 public API."""

from collections.abc import Sequence

from src.internal.providers.sponge.python.keccak_profiles import BytesLike, tuplehash as _compute


def digest(items: Sequence[BytesLike], custom: BytesLike, length: int) -> bytes:
    return _compute(136, True, items, custom, length)
