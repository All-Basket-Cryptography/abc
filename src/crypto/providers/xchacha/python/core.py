"""XChaCha nonce derivation over native OpenSSL ChaCha20 and ChaCha20-Poly1305."""
from struct import pack, unpack

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

_WORD_MASK = 2**32 - 1
_MAX_LENGTH = 2**31 - 1
_TAG_BYTES = 16


def _rotate(word, distance):
    return ((word << distance) | (word >> (32 - distance))) & _WORD_MASK


def _quarter(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & _WORD_MASK
    state[d] = _rotate(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _WORD_MASK
    state[b] = _rotate(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & _WORD_MASK
    state[d] = _rotate(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _WORD_MASK
    state[b] = _rotate(state[b] ^ state[c], 7)


def _hchacha20(key, prefix):
    state = list(unpack("<16I", b"expand 32-byte k" + key + prefix))
    for _ in range(10):
        _quarter(state, 0, 4, 8, 12)
        _quarter(state, 1, 5, 9, 13)
        _quarter(state, 2, 6, 10, 14)
        _quarter(state, 3, 7, 11, 15)
        _quarter(state, 0, 5, 10, 15)
        _quarter(state, 1, 6, 11, 12)
        _quarter(state, 2, 7, 8, 13)
        _quarter(state, 3, 4, 9, 14)
    return pack("<8I", *state[:4], *state[12:])


def _validate(key, nonce, *data):
    if not all(type(value) is bytes for value in (key, nonce, *data)):
        raise TypeError("Expected built-in bytes")
    if len(key) != 32 or len(nonce) != 24:
        raise ValueError("Expected a 32-byte key and a 24-byte nonce")


def xor(key, nonce, counter, data):
    """Apply the unauthenticated keystream beginning at a 32-bit block counter."""
    _validate(key, nonce, data)
    if type(counter) is not int or not 0 <= counter <= _WORD_MASK:
        raise ValueError("Expected a 32-bit unsigned block counter")
    if len(data) > _MAX_LENGTH or (len(data) + 63) // 64 > 2**32 - counter:
        raise ValueError("Input exceeds the XChaCha20 stream bounds")
    subkey = _hchacha20(key, nonce[:16])
    # The high half of the provider's 64-bit counter is zero for every emitted block.
    cipher = Cipher(algorithms.ChaCha20(subkey, pack("<Q", counter) + nonce[16:]), mode=None)
    encryptor = cipher.encryptor()
    return encryptor.update(data) + encryptor.finalize()


def seal(key, nonce, aad, plaintext):
    """Return ciphertext followed by the full 16-byte authentication tag."""
    _validate(key, nonce, aad, plaintext)
    if len(aad) > _MAX_LENGTH or len(plaintext) > _MAX_LENGTH - _TAG_BYTES:
        raise ValueError("Input exceeds the XChaCha20-Poly1305 bounds")
    cipher = ChaCha20Poly1305(_hchacha20(key, nonce[:16]))
    return cipher.encrypt(bytes(4) + nonce[16:], plaintext, aad)


def open_authenticated(key, nonce, aad, packet):
    """Return plaintext after successful authentication, or None on rejection."""
    _validate(key, nonce, aad, packet)
    if len(aad) > _MAX_LENGTH or len(packet) > _MAX_LENGTH:
        raise ValueError("Input exceeds the XChaCha20-Poly1305 bounds")
    if len(packet) < _TAG_BYTES:
        return None
    cipher = ChaCha20Poly1305(_hchacha20(key, nonce[:16]))
    try:
        return cipher.decrypt(bytes(4) + nonce[16:], packet, aad)
    except InvalidTag:
        return None
