"""Encryption and decryption primitives for fenc.

Each file is sealed with its own random salt: the Fernet key is derived
from the password via PBKDF2-HMAC-SHA256, so identical files produce
unrelated ciphertexts. On-disk format: [16-byte salt][Fernet token].
"""

import base64
import binascii
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
KEY_SIZE = 32
KEY_ITERATIONS = 600_000
ENC_SUFFIX = ".enc"
TMP_SUFFIX = ".fenc-tmp"


class ProcessingError(Exception):
    """Base exception for expected file processing errors."""


class WrongPassword(ProcessingError):
    pass


def derive_key(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KEY_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password))


def verify_roundtrip(blob: bytes, password: bytes, expected: bytes) -> None:
    if len(blob) <= SALT_SIZE:
        raise ValueError("encrypted output is too short")
    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    plain = Fernet(derive_key(password, salt)).decrypt(token)
    if plain != expected:
        raise ValueError("verification round-trip failed")


def encrypt_file(path: Path, password: bytes) -> Path:
    target = path.with_name(path.name + ENC_SUFFIX)
    if target.exists():
        raise FileExistsError(f"refusing to overwrite existing {target.name}")
    plaintext = path.read_bytes()
    salt = os.urandom(SALT_SIZE)
    token = Fernet(derive_key(password, salt)).encrypt(plaintext)
    tmp = target.with_name(target.name + TMP_SUFFIX)
    orig_mode = path.stat().st_mode & 0o777
    try:
        tmp.write_bytes(salt + token)
        verify_roundtrip(tmp.read_bytes(), password, plaintext)
        tmp.chmod(orig_mode)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
    path.unlink()
    return target


def decrypt_file(path: Path, password: bytes) -> Path:
    original_name = path.name[: -len(ENC_SUFFIX)]
    if not original_name:
        raise ValueError("cannot determine the original file name")
    target = path.with_name(original_name)
    if target.exists():
        raise FileExistsError(f"refusing to overwrite existing {target.name}")
    blob = path.read_bytes()
    if len(blob) <= SALT_SIZE:
        raise ValueError("file is too short to be a valid encrypted file")
    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    try:
        plaintext = Fernet(derive_key(password, salt)).decrypt(token)
    except (InvalidToken, binascii.Error):
        raise WrongPassword("wrong password or corrupted file") from None
    tmp = target.with_name(target.name + TMP_SUFFIX)
    orig_mode = path.stat().st_mode & 0o777
    try:
        tmp.write_bytes(plaintext)
        tmp.chmod(orig_mode)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
    path.unlink()
    return target
