"""AES feedback, CBC ciphertext stealing and GMAC through PyCA cryptography."""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.decrepit.ciphers.modes import CFB, CFB8, OFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_BLOCK = 16
_NONCE = 12
_MAX_INPUT = 2**31 - 1
_MODE_NAMES = ("cfb8", "cfb128", "ofb", "cs1", "cs2", "cs3", "gmac")
_KEY_WIDTHS = (16, 24, 32)
_FEEDBACK = {"cfb8": CFB8, "cfb128": CFB, "ofb": OFB}


def _prepare(profile, key, context, data, authenticating):
    if type(profile) is not int or not 1 <= profile <= 21 or (profile > 18) != authenticating:
        raise ValueError("Unknown AES mode")
    mode_index, key_index = divmod(profile - 1, 3)
    name = _MODE_NAMES[mode_index]
    if any(type(part) is not bytes for part in (key, context, data)):
        raise TypeError("Expected immutable bytes")
    if len(key) != _KEY_WIDTHS[key_index]:
        raise ValueError("Wrong AES key length")
    if len(context) != (_NONCE if authenticating else _BLOCK):
        raise ValueError("Expected a 12-byte GMAC nonce" if authenticating else "Expected a 16-byte AES IV")
    if len(data) > _MAX_INPUT:
        raise ValueError("AES input exceeds the profile limit")
    if name == "cfb128" and len(data) % _BLOCK:
        raise ValueError("CFB128 requires complete 16-byte segments")
    if name.startswith("cs") and len(data) < _BLOCK:
        raise ValueError("CBC ciphertext stealing requires at least one block")
    return name


def _transform(algorithm, mode, parts, opening, trailing=b""):
    cipher = Cipher(algorithm, mode)
    context = cipher.decryptor() if opening else cipher.encryptor()
    blocks = [context.update(part) for part in parts]
    blocks.append(context.finalize())
    blocks.append(trailing)
    return b"".join(blocks)


def _seal_stolen(name, algorithm, iv, data, tail_width, prefix_size):
    context = Cipher(algorithm, modes.CBC(iv)).encryptor()
    body = memoryview(context.update(data[:prefix_size + _BLOCK]))
    padded = data[-tail_width:].tobytes().ljust(_BLOCK, b"\x00")
    last = context.update(padded)
    context.finalize()

    prefix = body[:prefix_size]
    stolen = body[prefix_size:prefix_size + tail_width]
    return (b"".join((prefix, stolen, last)) if name == "cs1"
            else b"".join((prefix, last, stolen)))


def _open_stolen(name, algorithm, iv, data, tail_width, prefix_size):
    prefix = data[:prefix_size]
    if name == "cs1":
        stolen, last = data[prefix_size:prefix_size + tail_width], data[-_BLOCK:]
    else:
        last, stolen = data[prefix_size:prefix_size + _BLOCK], data[-tail_width:]
    if tail_width == _BLOCK:
        return _transform(algorithm, modes.CBC(iv), (prefix, stolen, last), True)

    # Undo the last CBC step to recover the missing bytes of its predecessor.
    unmasked = _transform(algorithm, modes.ECB(), (last,), True)
    restored = b"".join((stolen, memoryview(unmasked)[tail_width:]))
    tail = bytes(a ^ b for a, b in zip(unmasked[:tail_width], stolen, strict=True))
    return _transform(algorithm, modes.CBC(iv), (prefix, restored), True, tail)


def _cipher_bytes(profile, key, iv, data, *, opening):
    name = _prepare(profile, key, iv, data, False)
    algorithm = algorithms.AES(key)
    if name in _FEEDBACK:
        return _transform(algorithm, _FEEDBACK[name](iv), (data,), opening)

    remainder = len(data) % _BLOCK
    if len(data) == _BLOCK or (not remainder and name != "cs3"):
        return _transform(algorithm, modes.CBC(iv), (data,), opening)
    tail_width = remainder or _BLOCK
    prefix_size = len(data) - _BLOCK - tail_width
    transform = _open_stolen if opening else _seal_stolen
    return transform(name, algorithm, iv, memoryview(data), tail_width, prefix_size)


def seal(profile: int, key: bytes, iv: bytes, data: bytes) -> bytes:
    return _cipher_bytes(profile, key, iv, data, opening=False)


def open(profile: int, key: bytes, iv: bytes, data: bytes) -> bytes:
    return _cipher_bytes(profile, key, iv, data, opening=True)


def authenticate(profile: int, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    _prepare(profile, key, nonce, aad, True)
    return AESGCM(key).encrypt(nonce, b"", aad)


def verify(profile: int, key: bytes, nonce: bytes, aad: bytes, tag: bytes) -> bool:
    if type(tag) is not bytes or len(tag) != _BLOCK:
        return False
    try:
        _prepare(profile, key, nonce, aad, True)
        AESGCM(key).decrypt(nonce, tag, aad)
    except (InvalidTag, TypeError, ValueError):
        return False
    return True
