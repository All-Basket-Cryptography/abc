"""CPython provider entries for the ABC extended cryptographic profiles."""
import hashlib
import hmac

MAX_LENGTH = (2**31 - 1) // 8
MAX_ITERATIONS = 2**31 - 1
TAG_LENGTH = 16
HASHES = {
    "sha224": "sha224",
    "sha384": "sha384",
    "sha512-224": "sha512_224",
    "sha512-256": "sha512_256",
    "sha3-224": "sha3_224",
    "sha3-384": "sha3_384",
    "sha3-512": "sha3_512",
    "blake2s": "blake2s",
}
MACS = {
    "hmac-sha384": "sha384",
    "hmac-sha512": "sha512",
    "hmac-sha3-256": "sha3_256",
    "hmac-sha3-512": "sha3_512",
}
HKDFS = {"hkdf-sha384": ("sha384", 48), "hkdf-sha512": ("sha512", 64)}
PBKDF2S = {"pbkdf2-hmac-sha384": "sha384", "pbkdf2-hmac-sha512": "sha512"}


def _count(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"Expected an integer in the range {minimum} to {maximum}")
    return value


def _bytes(value, width=None):
    if not isinstance(value, bytes):
        raise TypeError("Expected bytes")
    if width is not None and len(value) != width:
        raise ValueError(f"Expected {width} bytes")
    return value


def digest(profile, message, length=None):
    message = _bytes(message)
    if profile == "shake128":
        return hashlib.shake_128(message).digest(_count(length, 0, MAX_LENGTH))
    if length is not None:
        raise ValueError("Fixed digest profiles determine their output width")
    return hashlib.new(HASHES[profile], message).digest()


def authenticate(profile, key, message):
    return hmac.digest(_bytes(key), _bytes(message), MACS[profile])


def hkdf(profile, ikm, salt, info, length):
    name, width = HKDFS[profile]
    _count(length, 0, 255 * width)
    ikm, salt, info = _bytes(ikm), _bytes(salt), _bytes(info)
    key = hmac.digest(salt or bytes(width), ikm, name)
    context = hmac.new(key, digestmod=name)
    previous = b""
    output = bytearray(length)
    for offset in range(0, length, width):
        block = context.copy()
        block.update(previous)
        block.update(info)
        block.update(bytes([offset // width + 1]))
        previous = block.digest()
        copied = min(width, length - offset)
        output[offset:offset + copied] = previous[:copied]
    return bytes(output)


def pbkdf2(profile, password, salt, iterations, length):
    _count(length, 1, MAX_LENGTH)
    _count(iterations, 1, MAX_ITERATIONS)
    return hashlib.pbkdf2_hmac(PBKDF2S[profile], _bytes(password), _bytes(salt), iterations, length)


def aes_block(profile, key, block, *, decrypt=False):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    width = {"aes128": 16, "aes192": 24}[profile]
    cipher = Cipher(algorithms.AES(_bytes(key, width)), modes.ECB())
    transform = cipher.decryptor() if decrypt else cipher.encryptor()
    return transform.update(_bytes(block, 16)) + transform.finalize()


def seal(key, nonce, aad, plaintext):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(_bytes(key, 16)).encrypt(_bytes(nonce, 12), _bytes(plaintext), _bytes(aad))


def open_authenticated(key, nonce, aad, packet):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    cipher = AESGCM(_bytes(key, 16))
    nonce, aad, packet = _bytes(nonce, 12), _bytes(aad), _bytes(packet)
    if len(packet) < TAG_LENGTH:
        return None
    try:
        return cipher.decrypt(nonce, packet, aad)
    except InvalidTag:
        return None
