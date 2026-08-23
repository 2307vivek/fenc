"""Command-line interface for fenc.

Usage:
    fenc encrypt <file-or-folder>
    fenc decrypt <file-or-folder>
"""

import argparse
import getpass
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from .crypto import (
    ENC_SUFFIX,
    TMP_SUFFIX,
    ProcessingError,
    decrypt_file,
    encrypt_file,
)
from .progress import ProgressTracker

EXIT_OK = 0
EXIT_ABORTED = 1
EXIT_FAILURES = 3


def get_version() -> str:
    try:
        return version("fenc")
    except PackageNotFoundError:  # pragma: no cover - package not installed
        return "0.0.0"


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
        "-V", "--version", action="version", version=f"%(prog)s {get_version()}"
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
