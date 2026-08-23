import os
import subprocess
import sys
from pathlib import Path

import pytest

import fenc
from conftest import PROJECT_ROOT, PASSWORD, corrupt_token, snapshot


class TestFolderEndToEnd:
    def test_full_roundtrip_preserves_everything(self, tree, cli):
        root, files = tree
        pristine = snapshot(root)

        rc, out, err = cli("encrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        enc_files = list(root.rglob("*.enc"))
        assert len(enc_files) == len(files)
        leftovers = [
            p
            for p in root.rglob("*")
            if p.is_file() and p.suffix != ".enc"
        ]
        assert leftovers == []

        rc, out, err = cli("decrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert snapshot(root) == pristine
        assert not list(root.rglob("*.enc"))

    def test_reencrypt_is_idempotent(self, tree, cli):
        root, files = tree
        rc, _, _ = cli("encrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        before = {p: p.read_bytes() for p in root.rglob("*.enc")}

        rc, out, err = cli("encrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "Nothing to encrypt" in out
        assert f"Ignoring {len(files)} already-encrypted file(s)" in out
        assert {p: p.read_bytes() for p in root.rglob("*.enc")} == before

    def test_partially_encrypted_folder_processes_only_rest(self, tree, cli):
        root, files = tree
        first = root / "readme.txt"
        fenc.encrypt_file(first, PASSWORD.encode())

        rc, out, _ = cli("encrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "Ignoring 1 already-encrypted file(s)" in out
        assert "encrypted notes/todo.md" in out
        assert not any(
            p.is_file() and p.suffix != ".enc" for p in root.rglob("*")
        )

    def test_wrong_password_fails_every_file_but_touches_nothing(self, tree, cli):
        root, files = tree
        cli("encrypt", root, extra_args=["--no-progress"])
        before = {p: p.read_bytes() for p in root.rglob("*.enc")}

        rc, out, err = cli("decrypt", root, password="totally-wrong", extra_args=["--no-progress"])
        assert rc == fenc.EXIT_FAILURES
        assert err.count("FAILED") == len(files)
        assert "Files that failed to process:" in out
        assert {p: p.read_bytes() for p in root.rglob("*.enc")} == before

    def test_corrupted_file_does_not_stop_other_files(self, tree, cli):
        root, files = tree
        cli("encrypt", root, extra_args=["--no-progress"])
        victim = root / "notes" / "todo.md.enc"
        original_victim_bytes = victim.read_bytes()
        victim.write_bytes(corrupt_token(original_victim_bytes))

        rc, out, err = cli("decrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_FAILURES
        assert (root / "readme.txt").exists()
        assert (root / "deep/a/b/c/treasure.dat").read_bytes() == files[
            "deep/a/b/c/treasure.dat"
        ]
        assert "FAILED   notes/todo.md.enc" in err
        assert "- notes/todo.md.enc" in out
        assert victim.read_bytes() == corrupt_token(original_victim_bytes)

    @pytest.mark.skipif(
        not hasattr(os, "geteuid") or os.geteuid() == 0,
        reason="permission-based failure needs non-root user",
    )
    def test_unreadable_file_does_not_stop_others(self, tree, cli, tmp_path_factory):
        root, files = tree
        blocked = root / "locked.txt"
        blocked.write_bytes(b"cannot read me")
        blocked.chmod(0o000)
        try:
            rc, out, err = cli("encrypt", root, extra_args=["--no-progress"])
            assert rc == fenc.EXIT_FAILURES
            assert "FAILED   locked.txt" in err
            assert (root / "readme.txt.enc").exists()
            assert not (root / "locked.txt.enc").exists()
        finally:
            blocked.chmod(0o644)

    def test_abort_at_confirmation_modifies_nothing(self, tree, cli):
        root, files = tree
        before = snapshot(root)
        rc, out, _ = cli("encrypt", root, answer="n", extra_args=["--no-progress"])
        assert rc == fenc.EXIT_ABORTED
        assert "Aborted, nothing was modified." in out
        assert snapshot(root) == before

    def test_empty_folder_is_a_clean_noop(self, tmp_path, cli):
        rc, out, _ = cli("encrypt", tmp_path, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "Nothing to encrypt" in out

        rc, out, _ = cli("decrypt", tmp_path, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "Nothing to decrypt" in out

    def test_encrypt_subfolder_with_only_enc_files_is_noop(self, tree, cli):
        root, _ = tree
        cli("encrypt", root, extra_args=["--no-progress"])
        notes = root / "notes"
        before = {p.name: p.read_bytes() for p in notes.iterdir()}

        rc, out, _ = cli("encrypt", notes, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "Nothing to encrypt" in out
        assert {p.name: p.read_bytes() for p in notes.iterdir()} == before

    def test_decrypt_refuses_overwrite_and_continues(self, tree, cli):
        root, files = tree
        cli("encrypt", root, extra_args=["--no-progress"])
        shadow = root / "notes" / "todo.md"
        shadow.write_bytes(b"user-made file")

        rc, out, err = cli("decrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_FAILURES
        assert "refusing to overwrite existing todo.md" in err
        assert shadow.read_bytes() == b"user-made file"
        assert (root / "notes" / "todo.md.enc").exists()
        assert (root / "readme.txt").exists()
        assert "- notes/todo.md.enc" in out

    def test_encrypt_refuses_overwrite_and_continues(self, tree, cli):
        root, files = tree
        stale = root / "stale.txt"
        stale.write_bytes(b"fresh content")
        stale_enc = root / "stale.txt.enc"
        stale_enc.write_bytes(b"old ciphertext")

        rc, out, err = cli("encrypt", root, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_FAILURES
        assert "refusing to overwrite existing stale.txt.enc" in err
        assert stale.read_bytes() == b"fresh content"
        assert stale_enc.read_bytes() == b"old ciphertext"
        assert (root / "readme.txt.enc").exists()


class TestSingleFile:
    def test_single_file_roundtrip_leaves_siblings_alone(self, tree, cli):
        root, files = tree
        target = root / "photos" / "holiday.jpg"
        rc, out, _ = cli("encrypt", target, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "About to encrypt 1 file 'holiday.jpg' in place." in out
        assert target.with_suffix(".jpg.enc").exists()
        assert not target.exists()
        assert (root / "readme.txt").exists()
        assert not (root / "readme.txt.enc").exists()

        enc = target.with_suffix(".jpg.enc")
        rc, out, _ = cli("decrypt", enc, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert target.read_bytes() == files["photos/holiday.jpg"]
        assert not enc.exists()

    def test_encrypt_already_encrypted_single_file_is_noop(self, tree, cli):
        root, _ = tree
        enc = root / "done.txt.enc"
        enc.write_bytes(b"ciphertext")
        rc, out, _ = cli("encrypt", enc, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "Nothing to do" in out
        assert "already encrypted" in out
        assert enc.read_bytes() == b"ciphertext"

    def test_decrypt_unencrypted_single_file_is_noop(self, tree, cli):
        root, _ = tree
        plain = root / "plain.txt"
        plain.write_bytes(b"data")
        rc, out, _ = cli("decrypt", plain, extra_args=["--no-progress"])
        assert rc == fenc.EXIT_OK
        assert "Nothing to do" in out
        assert "not an encrypted file" in out
        assert plain.read_bytes() == b"data"

    def test_wrong_password_single_file_logged_and_exit_3(self, tree, cli):
        root, _ = tree
        src = root / "solo.txt"
        src.write_bytes(b"data")
        enc = fenc.encrypt_file(src, PASSWORD.encode())
        rc, out, err = cli("decrypt", enc, password="bad", extra_args=["--no-progress"])
        assert rc == fenc.EXIT_FAILURES
        assert "wrong password or corrupted file" in err
        assert enc.exists()


class TestCliValidation:
    def test_no_arguments_exits_2(self):
        with pytest.raises(SystemExit) as excinfo:
            fenc.main([])
        assert excinfo.value.code == 2

    def test_invalid_subcommand_exits_2(self, tmp_path):
        with pytest.raises(SystemExit) as excinfo:
            fenc.main(["explode", str(tmp_path)])
        assert excinfo.value.code == 2

    def test_missing_path_argument_exits_2(self):
        with pytest.raises(SystemExit) as excinfo:
            fenc.main(["encrypt"])
        assert excinfo.value.code == 2

    def test_nonexistent_path_exits_2(self, tmp_path):
        missing = tmp_path / "does-not-exist"
        with pytest.raises(SystemExit) as excinfo:
            fenc.main(["encrypt", str(missing)])
        assert excinfo.value.code == 2

    def test_help_smoke_test_via_subprocess(self):
        result = subprocess.run(
            [sys.executable, "-m", "fenc", "--help"],
            capture_output=True,
            text=True,
            cwd=PROJECT_ROOT,
        )
        assert result.returncode == 0
        assert "encrypt" in result.stdout
        assert "decrypt" in result.stdout


class TestExitCodes:
    def test_constants_are_stable(self):
        assert fenc.EXIT_OK == 0
        assert fenc.EXIT_ABORTED == 1
        assert fenc.EXIT_FAILURES == 3
