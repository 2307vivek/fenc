import io
import os
import sys
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import fenc  # noqa: E402

PASSWORD = "correct-horse-battery-staple"

TREE_FILES = {
    "readme.txt": b"top level text\n",
    "empty.bin": b"",
    ".hidden": b"dot file\n",
    "notes/todo.md": b"- write tests\n",
    "deep/a/b/c/treasure.dat": bytes(range(256)) * 4,
    "photos/holiday.jpg": None,
    "unicode héllo wörld.txt": "naïve café ☕\n".encode("utf-8"),
    "noext": b"no extension here\n",
    "archive.tar.gz": None,
}


def build_tree(root: Path) -> dict:
    files = {}
    for rel, data in TREE_FILES.items():
        if data is None:
            data = os.urandom(1024)
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        files[rel] = data
    return files


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    files = build_tree(root)
    return root, files


@pytest.fixture
def cli(monkeypatch):
    def _cli(mode, target, password=PASSWORD, confirm=None, answer="y", extra_args=None):
        def fake_getpass(prompt=""):
            if "Confirm" in prompt:
                return confirm if confirm is not None else password
            return password

        monkeypatch.setattr("getpass.getpass", fake_getpass)
        monkeypatch.setattr("builtins.input", lambda prompt="": answer)
        out, err = io.StringIO(), io.StringIO()
        argv = [mode, str(target)]
        if extra_args:
            argv.extend(extra_args)
        with redirect_stdout(out), redirect_stderr(err):
            rc = fenc.main(argv)
        return rc, out.getvalue(), err.getvalue()

    return _cli


def corrupt_token(blob: bytes) -> bytes:
    head, token = blob[:16], bytearray(blob[16:])
    for i, byte in enumerate(token):
        if byte == ord("A"):
            token[i] = ord("B")
            break
    else:
        token[len(token) // 2] ^= 0x01
    return head + bytes(token)


def snapshot(root: Path) -> dict:
    state = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_file():
            state[rel] = path.read_bytes()
        elif path.is_dir():
            state[rel + "/"] = None
    return state
