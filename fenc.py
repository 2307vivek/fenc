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
import time
from importlib.metadata import version
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

__version__ = version("fenc")

SALT_SIZE = 16
KEY_SIZE = 32
KEY_ITERATIONS = 600_000
ENC_SUFFIX = ".enc"
TMP_SUFFIX = ".fenc-tmp"

EXIT_OK = 0
EXIT_ABORTED = 1
EXIT_FAILURES = 3

TERM_WIDTH = 120
SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴"]

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
RESET = "\033[0m"
BOLD = "\033[1m"


class ProgressTracker:
    def __init__(
        self,
        files: list[Path],
        base: Path,
        mode: str,
        show: bool = True,
        quiet: bool = False,
    ):
        self.files = files
        self.base = base
        self.mode = mode
        self.quiet = quiet
        self.show = show and sys.stderr.isatty() and not quiet
        self.total = len(files)
        self.done = 0
        self.failed = 0
        self.bytes_processed = 0
        self.total_bytes = sum(f.stat().st_size for f in files)
        self.start_time = time.time()
        self.last_update = 0.0
        self.spinner_idx = 0
        self.current_file: Path | None = None

        if self.show:
            self._print_header()

    def _print_header(self) -> None:
        verb = "Encrypting" if self.mode == "encrypt" else "Decrypting"
        print(f"{BOLD}{verb} {self.total} file(s)...{RESET}", file=sys.stderr)

    def start_file(self, path: Path) -> None:
        self.current_file = path
        if not self.show:
            return
        self._draw()

    def finish_file(self, success: bool, size: int) -> None:
        if success:
            self.done += 1
        else:
            self.failed += 1
        self.bytes_processed += size
        if self.show:
            self._draw()
        self.current_file = None

    def _draw(self) -> None:
        now = time.time()
        if now - self.last_update < 0.05 and self.current_file is not None:
            return
        self.last_update = now

        pct = (self.done + self.failed) / self.total * 100 if self.total else 100
        bar_len = 25
        filled = int(bar_len * pct / 100)
        bar = f"{GREEN}{'█' * filled}{RESET}{'░' * (bar_len - filled)}"

        elapsed = now - self.start_time
        speed = self.bytes_processed / elapsed if elapsed > 0 else 0
        remaining_bytes = self.total_bytes - self.bytes_processed
        eta = remaining_bytes / speed if speed > 0 else 0

        def fmt_speed(bps: float) -> str:
            for unit in ["B/s", "KB/s", "MB/s", "GB/s"]:
                if bps < 1024:
                    return f"{bps:.1f}{unit}"
                bps /= 1024
            return f"{bps:.1f}TB/s"

        def fmt_time(sec: float) -> str:
            if sec < 60:
                return f"{sec:.0f}s"
            m, s = divmod(sec, 60)
            return f"{m:.0f}m{s:.0f}s"

        verb = "Encrypting" if self.mode == "encrypt" else "Decrypting"
        current = ""
        if self.current_file is not None:
            name = self.current_file.name
            max_name = TERM_WIDTH - 70
            if len(name) > max_name:
                name = "…" + name[-(max_name - 1):]
            self.spinner_idx = (self.spinner_idx + 1) % len(SPINNER_FRAMES)
            current = f" {SPINNER_FRAMES[self.spinner_idx]} {name}"

        failed_str = f" {RED}{self.failed} failed{RESET}" if self.failed else ""
        line = (
            f"\r{verb}: [{bar}] {pct:5.1f}% "
            f"{self.done + self.failed}/{self.total}{failed_str} "
            f"{fmt_speed(speed):>8}  ETA: {fmt_time(eta):>6}{current}"
        )
        print(line[:TERM_WIDTH], end="", file=sys.stderr, flush=True)

    def close(self) -> None:
        if self.show:
            self._draw()
            print(file=sys.stderr)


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


def collect_files(folder: Path, mode: str) -> tuple[list[tuple[Path, int]], int]:
    script_self = Path(__file__).resolve() if "__file__" in globals() else None
    candidates: list[tuple[Path, int]] = []
    ignored_enc = 0
    for path in sorted(folder.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            continue
        if path.suffix == ENC_SUFFIX:
            ignored_enc += 1 if mode == "encrypt" else 0
            if mode == "decrypt":
                candidates.append((path, path.stat().st_size))
            continue
        if path.suffix == TMP_SUFFIX:
            continue
        if script_self is not None and path.resolve() == script_self:
            continue
        if mode == "encrypt":
            candidates.append((path, path.stat().st_size))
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


def run(mode: str, target: Path, show_progress: bool = True, quiet: bool = False) -> int:
    if target.is_file():
        eligible = (target.suffix == ENC_SUFFIX) == (mode == "decrypt")
        if not eligible:
            state = "already encrypted" if mode == "encrypt" else "not an encrypted file"
            print(f"Nothing to do: '{target.name}' is {state}.")
            return EXIT_OK
        files = [(target, target.stat().st_size)]
        base = target.parent
        ignored_enc = 0
    else:
        files, ignored_enc = collect_files(target, mode)
        base = target

    if mode == "encrypt" and ignored_enc and not quiet:
        print(f"Ignoring {ignored_enc} already-encrypted file(s).")

    if not files:
        if not quiet:
            print(f"Nothing to {mode}: no eligible files found under '{target}'.")
        return EXIT_OK

    password = prompt_password(confirm_needed=(mode == "encrypt"))

    if not confirm_action(len(files), target, mode, single=target.is_file()):
        print("Aborted, nothing was modified.")
        return EXIT_ABORTED

    done = failed = 0
    failed_files: list[Path] = []
    verb_past = "encrypted" if mode == "encrypt" else "decrypted"

    file_paths = [p for p, _ in files]
    tracker = ProgressTracker(file_paths, base, mode, show=show_progress, quiet=quiet)

    for path, size in files:
        rel = path.relative_to(base)
        tracker.start_file(rel)
        try:
            if mode == "encrypt":
                encrypt_file(path, password)
            else:
                decrypt_file(path, password)
        except ProcessingError as exc:
            failed += 1
            failed_files.append(rel)
            if not quiet and not show_progress:
                print(f"FAILED   {rel}: {exc}", file=sys.stderr)
        except OSError as exc:
            failed += 1
            failed_files.append(rel)
            if not quiet and not show_progress:
                print(f"FAILED   {rel}: {exc}", file=sys.stderr)
        else:
            done += 1
            if not quiet and not show_progress:
                print(f"{verb_past:>9} {rel}")
        tracker.finish_file(success=(rel not in failed_files), size=size)

    tracker.close()

    if not quiet:
        print(f"\nDone: {done} file(s) {verb_past}, {failed} failed.")
        if failed_files:
            print("Files that failed to process:")
            for name in failed_files:
                print(f"  - {name}")
    return EXIT_FAILURES if failed else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parent_parser = argparse.ArgumentParser(add_help=False)
    parent_parser.add_argument(
        "--no-progress", action="store_true", help="disable progress bar"
    )
    parent_parser.add_argument(
        "-q", "--quiet", action="store_true", help="suppress all output"
    )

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

    enc_parser = subparsers.add_parser("encrypt", help="encrypt a single file or all unencrypted files in-place", parents=[parent_parser])
    enc_parser.add_argument("path", type=Path, help="file or folder to encrypt")

    dec_parser = subparsers.add_parser("decrypt", help="decrypt a single *.enc file or all *.enc files in-place", parents=[parent_parser])
    dec_parser.add_argument("path", type=Path, help="file or folder to decrypt")

    args = parser.parse_args(argv)

    target: Path = args.path.expanduser().resolve()
    if not (target.is_file() or target.is_dir()):
        parser.error(f"'{args.path}' is not an existing file or directory")

    try:
        return run(args.mode, target, show_progress=not args.no_progress, quiet=args.quiet)
    except KeyboardInterrupt:
        if not args.quiet:
            print("\nInterrupted.", file=sys.stderr)
        return EXIT_ABORTED


if __name__ == "__main__":
    sys.exit(main())
