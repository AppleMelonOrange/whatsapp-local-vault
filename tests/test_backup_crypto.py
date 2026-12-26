"""Unit tests for wa_vault.crypto using synthetic keys and streams."""

from __future__ import annotations

import hashlib
import io
import os
import plistlib
import struct
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from wa_vault.crypto import (
    SQLITE_MAGIC,
    KeyBag,
    WrongPasswordError,
    decrypt_stream,
    parse_mbfile,
    unwrap_file_key,
)


def _tlv(tag: str, val: bytes) -> bytes:
    return tag.encode("ascii") + struct.pack(">I", len(val)) + val


def _make_synthetic_keybag(password: str, class_keys: dict[int, bytes]) -> bytes:
    salt = os.urandom(20)
    dpsl = os.urandom(20)
    iter_count = 100
    dpic = 100

    pw = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), dpsl, dpic, 32)
    passcode_key = hashlib.pbkdf2_hmac("sha1", pw, salt, iter_count, 32)

    parts = [
        _tlv("VERS", struct.pack(">I", 5)),
        _tlv("TYPE", struct.pack(">I", 1)),
        _tlv("UUID", os.urandom(16)),
        _tlv("SALT", salt),
        _tlv("ITER", struct.pack(">I", iter_count)),
        _tlv("DPWT", struct.pack(">I", 1)),
        _tlv("DPIC", struct.pack(">I", dpic)),
        _tlv("DPSL", dpsl),
    ]
    for clas, key in class_keys.items():
        parts.extend(
            [
                _tlv("UUID", os.urandom(16)),
                _tlv("CLAS", struct.pack(">I", clas)),
                _tlv("WRAP", struct.pack(">I", 2)),
                _tlv("KTYP", struct.pack(">I", 0)),
                _tlv("WPKY", aes_key_wrap(passcode_key, key)),
            ]
        )
    return b"".join(parts)


def _aes_cbc_encrypt(key: bytes, plaintext: bytes) -> bytes:
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    enc = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).encryptor()
    return enc.update(padded) + enc.finalize()


class TestBackupCrypto(unittest.TestCase):
    def test_keybag_parse_unlock_and_wrong_password(self) -> None:
        raw_class_keys = {1: os.urandom(32), 3: os.urandom(32)}
        raw_bag = _make_synthetic_keybag("correct-horse", raw_class_keys)
        bag = KeyBag.parse(raw_bag)

        self.assertEqual(bag.vers, 5)
        self.assertEqual(bag.dpic, 100)
        self.assertEqual(bag.iter_count, 100)
        self.assertEqual(set(bag.class_keys.keys()), {1, 3})

        unlocked = bag.unlock("correct-horse")
        self.assertEqual(unlocked, raw_class_keys)

        with self.assertRaises(WrongPasswordError):
            bag.unlock("wrong-password")

    def test_unwrap_file_key(self) -> None:
        class_key = os.urandom(32)
        file_key = os.urandom(32)
        wrapped = struct.pack("<I", 3) + aes_key_wrap(class_key, file_key)
        self.assertEqual(unwrap_file_key(wrapped, {3: class_key}), file_key)

    def test_parse_mbfile_both_layouts(self) -> None:
        key_bytes = b"\x03\x00\x00\x00" + b"\xaa" * 40
        blob_nsdata = plistlib.dumps(
            {
                "$archiver": "NSKeyedArchiver",
                "$top": {"root": plistlib.UID(1)},
                "$objects": [
                    "$null",
                    {
                        "Size": 12345,
                        "ProtectionClass": 3,
                        "LastModified": 1700000000,
                        "EncryptionKey": plistlib.UID(2),
                    },
                    {"NS.data": key_bytes},
                ],
            },
            fmt=plistlib.FMT_BINARY,
        )
        parsed = parse_mbfile(blob_nsdata)
        self.assertEqual(parsed["size"], 12345)
        self.assertEqual(parsed["protection_class"], 3)
        self.assertEqual(parsed["last_modified"], 1700000000)
        self.assertEqual(parsed["encryption_key"], key_bytes)

        blob_direct = plistlib.dumps(
            {
                "$archiver": "NSKeyedArchiver",
                "$top": {"root": plistlib.UID(1)},
                "$objects": [
                    "$null",
                    {
                        "Size": 77,
                        "ProtectionClass": 2,
                        "EncryptionKey": plistlib.UID(2),
                    },
                    key_bytes,
                ],
            },
            fmt=plistlib.FMT_BINARY,
        )
        parsed_direct = parse_mbfile(blob_direct)
        self.assertEqual(parsed_direct["size"], 77)
        self.assertEqual(parsed_direct["protection_class"], 2)
        self.assertEqual(parsed_direct["encryption_key"], key_bytes)

    def test_decrypt_stream_pkcs7_and_magic_check(self) -> None:
        key = os.urandom(32)
        payload = SQLITE_MAGIC + b"A" * 205
        ciphertext = _aes_cbc_encrypt(key, payload)

        out = io.BytesIO()
        written = decrypt_stream(
            io.BytesIO(ciphertext),
            out,
            key=key,
            strip_pkcs7=True,
            magic_prefix=SQLITE_MAGIC,
            chunk_size=64,
        )
        self.assertEqual(written, len(payload))
        self.assertEqual(out.getvalue(), payload)

        wrong_key = os.urandom(32)
        with self.assertRaises(ValueError):
            decrypt_stream(
                io.BytesIO(ciphertext),
                io.BytesIO(),
                key=wrong_key,
                strip_pkcs7=True,
                magic_prefix=SQLITE_MAGIC,
                chunk_size=64,
            )

    def test_decrypt_stream_expected_size_truncation(self) -> None:
        key = os.urandom(32)
        payload = os.urandom(199)  # non-block-aligned
        ciphertext = _aes_cbc_encrypt(key, payload)

        out = io.BytesIO()
        written = decrypt_stream(
            io.BytesIO(ciphertext),
            out,
            key=key,
            expected_size=len(payload),
            chunk_size=64,
        )
        self.assertEqual(written, len(payload))
        self.assertEqual(out.getvalue(), payload)


if __name__ == "__main__":
    unittest.main()
