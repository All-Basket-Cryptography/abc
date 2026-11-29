"""Regenerate AES mode fixtures from published vectors and PyCA cryptography."""

import argparse
from pathlib import Path

from cryptography.hazmat.primitives import cmac, keywrap
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

from .aes_modes_native import FIXTURE, PROFILES


HEX = bytes.fromhex
BLOCK_KEYS = (
    "2b7e151628aed2a6abf7158809cf4f3c",
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
)
SP800_38A_INPUT = (
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
CBC_OUTPUTS = (
    "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
    "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"
    "571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd",
    "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
    "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b",
)
CTR_OUTPUTS = (
    "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
    "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
    "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94"
    "1e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050",
    "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
    "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
)


def published():
    yield "# NIST SP 800-38A F.2.1, F.2.3 and F.2.5 (CBC), F.5.1, F.5.3 and F.5.5 (CTR)."
    for index, (key, output) in enumerate(zip(BLOCK_KEYS, CBC_OUTPUTS, strict=True), 1):
        yield index, key, "000102030405060708090a0b0c0d0e0f", SP800_38A_INPUT, output
    for index, (key, output) in enumerate(zip(BLOCK_KEYS, CTR_OUTPUTS, strict=True), 4):
        yield index, key, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", SP800_38A_INPUT, output

    yield "# RFC 4493 section 4 (AES-128-CMAC, 0, 16, 40 and 64 bytes)."
    for length, tag in (
        (0, "bb1d6929e95937287fa37d129b756746"),
        (16, "070a16b46b4d4144f79bdd9dd04a287c"),
        (40, "dfa66747de9ae63030ca32611497c827"),
        (64, "51f0bebf7e3b9d92fc49741779363cfe"),
    ):
        yield 7, BLOCK_KEYS[0], "", SP800_38A_INPUT[:length * 2], tag
    yield "# NIST AES_CMAC.pdf, CMAC-AES192 and CMAC-AES256, example 1 (empty message)."
    yield 8, BLOCK_KEYS[1], "", "", "d17ddf46adaacde531cac483de7a9367"
    yield 9, BLOCK_KEYS[2], "", "", "028962f61b7bf89efc6b551f4667d983"

    yield "# RFC 5297 appendix A.1 (one associated-data component)."
    yield (10, "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
           "101112131415161718191a1b1c1d1e1f2021222324252627", "112233445566778899aabbccddee",
           "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c")

    yield "# RFC 3394 sections 4.1 to 4.3 (AES-KW at all key sizes)."
    for index, output in enumerate((
        "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
        "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d",
        "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7",
    ), 13):
        yield index, bytes(range((index - 13) * 8 + 16)).hex(), "", "00112233445566778899aabbccddeeff", output

    yield "# RFC 5649 section 6 (AES-192-KWP, longer input and single-block case)."
    key = "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8"
    yield (17, key, "", "c37b7e6492584340bed12207808941155068f738",
           "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a")
    yield 17, key, "", "466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"

    yield "# NIST CAVP XTSGenAES128.rsp and XTSGenAES256.rsp, 128 hex str, ENCRYPT COUNT=1."
    yield (19, "a1b90cba3f06ac353b2c343876081762090923026e91771815f29dab01932f2f",
           "4faef7117cda59c66e4b92013e768ad5", "ebabce95b14d3c8d6fb350390790311c",
           "778ae8b43cb98d5a825081d5be471c63")
    yield (20, "1ea661c58d943a0e4801e42f4b0947149e7f9f8e3e68d0c7505210bd311a0e7cd"
               "6e13ffdf2418d8d1911c004cda58da3d619b7e2b9141e58318eea392cf41b08",
           "adf8d92627464ad2f0428e84a9f87564", "2eedea52cd8215e1acc647e810bbc3642e87287f8d2e57e36c0a24fbc12a202e",
           "cbaad0e2f6cea3f50b37f934d46a9b130b9d54f07e34f36af793e86f73c6d7db")


def encrypt(index, key, context, message):
    mode = PROFILES[index - 1][0].split("-")[1]
    if mode == "cmac":
        tag = cmac.CMAC(algorithms.AES(key))
        tag.update(message)
        return tag.finalize()
    if mode == "siv":
        return AESSIV(key).encrypt(message, [context])
    if mode == "kw":
        return keywrap.aes_key_wrap(key, message)
    if mode == "kwp":
        return keywrap.aes_key_wrap_with_padding(key, message)
    cipher_mode = {"cbc": modes.CBC, "ctr": modes.CTR, "xts": modes.XTS}[mode]
    operation = Cipher(algorithms.AES(key), cipher_mode(context)).encryptor()
    return operation.update(message) + operation.finalize()


def sequence(length, salt):
    return bytes((73 * offset + 11 * salt) & 0xff for offset in range(length))


def vectors():
    yield "# Profile ID | key | context | input | expected output. Hex, with empty fields allowed."
    for record in published():
        if isinstance(record, str):
            yield record
            continue
        index, key, context, message, expected = record
        actual = encrypt(index, HEX(key), HEX(context), HEX(message)).hex()
        if actual != expected:
            raise ValueError(f"independent oracle disagrees with published vector for {PROFILES[index - 1][0]}")
        yield "|".join((str(index), key, context, message, expected))

    lengths = {
        "cbc": (16, 32, 48, 256),
        "ctr": (0, 1, 15, 16, 17, 31, 32, 33, 256),
        "cmac": (0, 1, 15, 16, 17, 31, 32, 33, 256),
        "siv": (0, 1, 15, 16, 17, 31, 32, 33, 256),
        "kw": (16, 24, 32, 64),
        "kwp": (1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64),
        "xts": (*range(16, 33), 47, 48, 49, 512),
    }
    yield "# Supplemental deterministic cases generated with PyCA cryptography 50.0.2."
    for index, (name, _, key_size) in enumerate(PROFILES, 1):
        mode = name.split("-")[1]
        key = sequence(key_size, index)
        for size in lengths[mode]:
            if mode in {"cbc", "xts"}:
                context = sequence(16, size)
            elif mode == "ctr":
                context = sequence(13, index) + b"\x00\xff\xff"
            elif mode == "siv":
                context = sequence(size % 19, index)
            else:
                context = b""
            data = sequence(size, index + size)
            expected = encrypt(index, key, context, data)
            yield "|".join((str(index), key.hex(), context.hex(), data.hex(), expected.hex()))

    yield "# CTR counter ceiling (last legal block and carry into the last legal block)."
    for index in range(4, 7):
        key = sequence(PROFILES[index - 1][2], index)
        for size, counter in ((16, (1 << 128) - 1), (32, (1 << 128) - 2)):
            context = counter.to_bytes(16, "big")
            data = sequence(size, index)
            expected = encrypt(index, key, context, data)
            yield "|".join((str(index), key.hex(), context.hex(), data.hex(), expected.hex()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=FIXTURE)
    destination = parser.parse_args().output
    lines = list(vectors())
    destination.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
    print(f"generated {sum(not line.startswith('#') for line in lines)} AES vectors")


if __name__ == "__main__":
    main()
