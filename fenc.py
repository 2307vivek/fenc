#!/usr/bin/env python3
"""Encrypt or decrypt files or whole folders using a password.

Usage:
    python3 fenc.py encrypt <file-or-folder>
    python3 fenc.py decrypt <file-or-folder>
"""

import argparse
import base64
import binascii
import getpass
import os
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from importlib.metadata import version

__version__ = version("fenc")

SALT_SIZE = 16
KEY_SIZE = 32
KEY_ITERATIONS = 600_000
ENC_SUFFIX = ".enc"
TMP_SUFFIX = ".fenc-tmp"

EXIT_OK = 0
EXIT_ABORTED = 1
EXIT_FAILURES = 3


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


def collect_files(folder: Path, mode: str) -> tuple[list[Path], int]:
    script_self = Path(__file__).resolve() if "__file__" in globals() else None
    candidates: list[Path] = []
    ignored_enc = 0
    for path in sorted(folder.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            continue
        if path.suffix == ENC_SUFFIX:
            ignored_enc += 1 if mode == "encrypt" else 0
            if mode == "decrypt":
                candidates.append(path)
            continue
        if path.suffix == TMP_SUFFIX:
            continue
        if script_self is not None and path.resolve() == script_self:
            continue
        if mode == "encrypt":
            candidates.append(path)
    return candidates, ignored_enc


def prompt_password(confirm_needed: bool) -> bytes:
    while True:
        password = getpass.getpass("Password: ")
        if not password:
            print("Password must not be empty.")
            continue
        if confirm_needed:
            again = getpass.getpass("Confirm password: ")
            if password != again:
                print("Passwords do not match, try again.")
                continue
        return password.encode()


def confirm_action(count: int, target: Path, action: str, single: bool) -> bool:
    where = f"file '{target.name}'" if single else f"file(s) under '{target}'"
    print(f"\nAbout to {action} {count} {where} in place.")
    answer = input("Continue? [y/N] ").strip().lower()
    return answer in ("y", "yes")


def run(mode: str, target: Path) -> int:
    if target.is_file():
        eligible = (target.suffix == ENC_SUFFIX) == (mode == "decrypt")
        if not eligible:
            state = "already encrypted" if mode == "encrypt" else "not an encrypted file"
            print(f"Nothing to do: '{target.name}' is {state}.")
            return EXIT_OK
        files = [target]
        base = target.parent
        ignored_enc = 0
    else:
        files, ignored_enc = collect_files(target, mode)
        base = target

    if mode == "encrypt" and ignored_enc:
        print(f"Ignoring {ignored_enc} already-encrypted file(s).")

    if not files:
        print(f"Nothing to {mode}: no eligible files found under '{target}'.")
        return EXIT_OK

    password = prompt_password(confirm_needed=(mode == "encrypt"))

    if not confirm_action(len(files), target, mode, single=target.is_file()):
        print("Aborted, nothing was modified.")
        return EXIT_ABORTED

    done = failed = 0
    failed_files: list[Path] = []
    verb_past = "encrypted" if mode == "encrypt" else "decrypted"
    for path in files:
        rel = path.relative_to(base)
        try:
            if mode == "encrypt":
                encrypt_file(path, password)
            else:
                decrypt_file(path, password)
        except ProcessingError as exc:
            failed += 1
            failed_files.append(rel)
            print(f"FAILED   {rel}: {exc}", file=sys.stderr)
        except OSError as exc:
            failed += 1
            failed_files.append(rel)
            print(f"FAILED   {rel}: {exc}", file=sys.stderr)
        else:
            done += 1
            print(f"{verb_past:>9} {rel}")

    print(f"\nDone: {done} file(s) {verb_past}, {failed} failed.")
    if failed_files:
        print("Files that failed to process:")
        for name in failed_files:
            print(f"  - {name}")
    return EXIT_FAILURES if failed else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Encrypt or decrypt a single file or every file in a folder (recursively) using a password.",
        epilog=(
            f"Encrypted files are stored with a '{ENC_SUFFIX}' suffix; "
            f"encrypt skips existing '{ENC_SUFFIX}' files and decrypt only processes them."
        ),
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="mode", required=True, metavar="{encrypt,decrypt}")

    enc_parser = subparsers.add_parser("encrypt", help="encrypt a single file or all unencrypted files in-place")
    enc_parser.add_argument("path", type=Path, help="file or folder to encrypt")

    dec_parser = subparsers.add_parser("decrypt", help="decrypt a single *.enc file or all *.enc files in-place")
    dec_parser.add_argument("path", type=Path, help="file or folder to decrypt")

    args = parser.parse_args(argv)

    target: Path = args.path.expanduser().resolve()
    if not (target.is_file() or target.is_dir()):
        parser.error(f"'{args.path}' is not an existing file or directory")

    try:
        return run(args.mode, target)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_ABORTED


if __name__ == "__main__":
    sys.exit(main())
