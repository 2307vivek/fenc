import getpass
import os
import stat
import sys
from unittest import mock

import pytest
from cryptography.fernet import Fernet, InvalidToken

import fenc
from conftest import corrupt_token

SALT = b"0123456789abcdef"


class TestDeriveKey:
    def test_deterministic(self):
        assert fenc.derive_key(b"pw", SALT) == fenc.derive_key(b"pw", SALT)

    def test_different_salt_different_key(self):
        assert fenc.derive_key(b"pw", SALT) != fenc.derive_key(b"pw", SALT[::-1])

    def test_different_password_different_key(self):
        assert fenc.derive_key(b"pw1", SALT) != fenc.derive_key(b"pw2", SALT)

    def test_produces_valid_fernet_key(self):
        key = fenc.derive_key(b"pw", SALT)
        assert len(key) == 44
        Fernet(key)

    def test_accepts_unicode_password(self):
        key = fenc.derive_key("pässwörd☕".encode("utf-8"), SALT)
        Fernet(key)


class TestVerifyRoundtrip:
    def make_blob(self, tmp_path, content=b"data"):
        p = tmp_path / "f.txt"
        p.write_bytes(content)
        target = fenc.encrypt_file(p, b"pw")
        return target.read_bytes(), content

    def test_valid_blob_passes(self, tmp_path):
        blob, content = self.make_blob(tmp_path)
        fenc.verify_roundtrip(blob, b"pw", content)

    def test_tampered_token_raises(self, tmp_path):
        blob, _ = self.make_blob(tmp_path)
        with pytest.raises(Exception):
            fenc.verify_roundtrip(corrupt_token(blob), b"pw", b"data")

    def test_too_short_blob_raises(self):
        with pytest.raises(ValueError):
            fenc.verify_roundtrip(b"short", b"pw", b"data")

    def test_wrong_content_raises(self, tmp_path):
        blob, _ = self.make_blob(tmp_path)
        with pytest.raises(ValueError):
            fenc.verify_roundtrip(blob, b"pw", b"different")


class TestEncryptFile:
    def test_creates_enc_and_removes_original(self, tmp_path):
        src = tmp_path / "a.txt"
        src.write_bytes(b"secret data")
        target = fenc.encrypt_file(src, b"pw")
        assert not src.exists()
        assert target == tmp_path / "a.txt.enc"
        assert target.is_file()

    def test_output_format_salt_plus_fernet(self, tmp_path):
        src = tmp_path / "a.txt"
        src.write_bytes(b"x")
        blob = fenc.encrypt_file(src, b"pw").read_bytes()
        assert len(blob) > fenc.SALT_SIZE
        salt, token = blob[: fenc.SALT_SIZE], blob[fenc.SALT_SIZE :]
        plain = Fernet(fenc.derive_key(b"pw", salt)).decrypt(token)
        assert plain == b"x"

    def test_empty_file(self, tmp_path):
        src = tmp_path / "empty"
        src.write_bytes(b"")
        target = fenc.encrypt_file(src, b"pw")
        assert fenc.decrypt_file(target, b"pw").read_bytes() == b""
        assert (tmp_path / "empty").exists()

    def test_large_binary_file(self, tmp_path):
        data = os.urandom(1_000_000)
        src = tmp_path / "big.bin"
        src.write_bytes(data)
        target = fenc.encrypt_file(src, b"pw")
        assert fenc.decrypt_file(target, b"pw").read_bytes() == data

    def test_unicode_and_space_filename(self, tmp_path):
        src = tmp_path / "naïve file ☕.txt"
        src.write_bytes(b"content")
        target = fenc.encrypt_file(src, b"pw")
        assert target.name == "naïve file ☕.txt.enc"

    def test_no_extension_filename(self, tmp_path):
        src = tmp_path / "README"
        src.write_bytes(b"content")
        target = fenc.encrypt_file(src, b"pw")
        assert target.name == "README.enc"

    def test_double_extension(self, tmp_path):
        src = tmp_path / "archive.tar.gz"
        src.write_bytes(b"content")
        target = fenc.encrypt_file(src, b"pw")
        assert target.name == "archive.tar.gz.enc"
        back = fenc.decrypt_file(target, b"pw")
        assert back.name == "archive.tar.gz"

    def test_refuses_overwrite_existing_target(self, tmp_path):
        src = tmp_path / "a.txt"
        src.write_bytes(b"new")
        existing = tmp_path / "a.txt.enc"
        existing.write_bytes(b"old ciphertext")
        with pytest.raises(FileExistsError):
            fenc.encrypt_file(src, b"pw")
        assert src.read_bytes() == b"new"
        assert existing.read_bytes() == b"old ciphertext"

    def test_no_tmp_files_left_behind(self, tmp_path):
        src = tmp_path / "a.txt"
        src.write_bytes(b"data")
        fenc.encrypt_file(src, b"pw")
        leftovers = [p for p in tmp_path.iterdir() if p.suffix == fenc.TMP_SUFFIX]
        assert leftovers == []

    def test_unique_salts_for_identical_content(self, tmp_path):
        for name in ("one.txt", "two.txt"):
            (tmp_path / name).write_bytes(b"same content")
        t1 = fenc.encrypt_file(tmp_path / "one.txt", b"pw")
        t2 = fenc.encrypt_file(tmp_path / "two.txt", b"pw")
        b1, b2 = t1.read_bytes(), t2.read_bytes()
        assert b1[: fenc.SALT_SIZE] != b2[: fenc.SALT_SIZE]
        assert b1 != b2


class TestDecryptFile:
    def encrypt_helper(self, tmp_path, name="a.txt", content=b"secret", pw=b"pw"):
        src = tmp_path / name
        src.write_bytes(content)
        return fenc.encrypt_file(src, pw), content

    def test_restores_exact_content_and_removes_enc(self, tmp_path):
        target, content = self.encrypt_helper(tmp_path, content=os.urandom(999))
        original = fenc.decrypt_file(target, b"pw")
        assert original == tmp_path / "a.txt"
        assert original.read_bytes() == content
        assert not target.exists()

    def test_wrong_password_raises_wrong_password_error(self, tmp_path):
        target, _ = self.encrypt_helper(tmp_path, pw=b"right")
        with pytest.raises(fenc.WrongPassword):
            fenc.decrypt_file(target, b"wrong")

    def test_corrupted_token_raises_wrong_password_error(self, tmp_path):
        target, _ = self.encrypt_helper(tmp_path)
        target.write_bytes(corrupt_token(target.read_bytes()))
        with pytest.raises(fenc.WrongPassword):
            fenc.decrypt_file(target, b"pw")

    def test_garbage_non_base64_raises_wrong_password_error(self, tmp_path):
        target, _ = self.encrypt_helper(tmp_path)
        target.write_bytes(os.urandom(64))
        with pytest.raises(fenc.WrongPassword):
            fenc.decrypt_file(target, b"pw")

    def test_truncated_file_raises_value_error(self, tmp_path):
        target, _ = self.encrypt_helper(tmp_path)
        target.write_bytes(target.read_bytes()[:10])
        with pytest.raises(ValueError):
            fenc.decrypt_file(target, b"pw")

    def test_salt_only_file_raises_value_error(self, tmp_path):
        target, _ = self.encrypt_helper(tmp_path)
        target.write_bytes(os.urandom(fenc.SALT_SIZE))
        with pytest.raises(ValueError):
            fenc.decrypt_file(target, b"pw")

    def test_bare_enc_name_raises_value_error(self, tmp_path):
        bare = tmp_path / ".enc"
        bare.write_bytes(os.urandom(64))
        with pytest.raises(ValueError):
            fenc.decrypt_file(bare, b"pw")

    def test_temp_file_cleaned_up_on_verify_failure(self, tmp_path, monkeypatch):
        src = tmp_path / "a.txt"
        src.write_bytes(b"data")
        original_verify = fenc.verify_roundtrip

        def fail_verify(*args, **kwargs):
            raise ValueError("forced verification failure")

        monkeypatch.setattr(fenc, "verify_roundtrip", fail_verify)
        with pytest.raises(ValueError):
            fenc.encrypt_file(src, b"pw")
        leftovers = [p for p in tmp_path.iterdir() if p.suffix == fenc.TMP_SUFFIX]
        assert leftovers == []
        assert src.exists()

    def test_temp_file_cleaned_up_on_decrypt_exception(self, tmp_path, monkeypatch):
        target, _ = self.encrypt_helper(tmp_path)
        original_replace = os.replace

        def fail_replace(*args, **kwargs):
            raise OSError("forced replace failure")

        monkeypatch.setattr(os, "replace", fail_replace)
        with pytest.raises(OSError):
            fenc.decrypt_file(target, b"pw")
        leftovers = [p for p in tmp_path.iterdir() if p.suffix == fenc.TMP_SUFFIX]
        assert leftovers == []
        assert target.exists()

    def test_refuses_overwrite_existing_plaintext(self, tmp_path):
        target, _ = self.encrypt_helper(tmp_path)
        plain = tmp_path / "a.txt"
        plain.write_bytes(b"precious plaintext")
        with pytest.raises(FileExistsError):
            fenc.decrypt_file(target, b"pw")
        assert plain.read_bytes() == b"precious plaintext"
        assert target.exists()


class TestPermissionPreservation:
    def test_encrypt_preserves_file_mode(self, tmp_path):
        src = tmp_path / "secret.txt"
        src.write_bytes(b"sensitive")
        src.chmod(0o600)
        target = fenc.encrypt_file(src, b"pw")
        restored = fenc.decrypt_file(target, b"pw")
        assert stat.S_IMODE(restored.stat().st_mode) == 0o600

    def test_encrypt_preserves_executable_bit(self, tmp_path):
        src = tmp_path / "script.sh"
        src.write_bytes(b"#!/bin/sh\necho hi")
        src.chmod(0o755)
        target = fenc.encrypt_file(src, b"pw")
        restored = fenc.decrypt_file(target, b"pw")
        assert stat.S_IMODE(restored.stat().st_mode) == 0o755


class TestCollectFiles:
    def build(self, root):
        files = {
            root / "a.txt": b"1",
            root / "sub" / "b.txt": b"2",
            root / "c.enc": b"3",
            root / "sub" / "d.enc": b"4",
            root / "junk.fenc-tmp": b"5",
        }
        for path, data in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return files

    def test_encrypt_selects_unencrypted_recursively(self, tmp_path):
        self.build(tmp_path)
        candidates, ignored = fenc.collect_files(tmp_path, "encrypt")
        names = {p[0].name for p in candidates}
        assert names == {"a.txt", "b.txt"}
        assert ignored == 2

    def test_decrypt_selects_only_enc(self, tmp_path):
        self.build(tmp_path)
        candidates, ignored = fenc.collect_files(tmp_path, "decrypt")
        assert {p[0].name for p in candidates} == {"c.enc", "d.enc"}
        assert ignored == 0

    def test_skips_script_itself_in_encrypt_mode(self, tmp_path, monkeypatch):
        fake_self = tmp_path / "fenc.py"
        fake_self.write_bytes(b"#!/usr/bin/env python3")
        monkeypatch.setattr(fenc, "__file__", str(fake_self))
        candidates, _ = fenc.collect_files(tmp_path, "encrypt")
        assert candidates == []

    def test_empty_folder(self, tmp_path):
        assert fenc.collect_files(tmp_path, "encrypt") == ([], 0)
        assert fenc.collect_files(tmp_path, "decrypt") == ([], 0)

    def test_directories_never_collected(self, tmp_path):
        (tmp_path / "sub").mkdir()
        candidates, _ = fenc.collect_files(tmp_path, "encrypt")
        assert all(p.is_file() for p in candidates)

    def test_skips_symlinks_in_encrypt_mode(self, tmp_path):
        real_file = tmp_path / "real.txt"
        real_file.write_bytes(b"real content")
        link = tmp_path / "link.txt"
        link.symlink_to(real_file)
        candidates, _ = fenc.collect_files(tmp_path, "encrypt")
        # symlink should be skipped, but target file should be collected
        assert len(candidates) == 1
        assert candidates[0][0].name == "real.txt"

    def test_skips_symlinks_in_decrypt_mode(self, tmp_path):
        real_enc = tmp_path / "real.txt.enc"
        real_enc.write_bytes(b"ciphertext")
        link = tmp_path / "link.txt.enc"
        link.symlink_to(real_enc)
        candidates, _ = fenc.collect_files(tmp_path, "decrypt")
        # symlink should be skipped, but target .enc file should be collected
        assert len(candidates) == 1
        assert candidates[0][0].name == "real.txt.enc"


class TestPromptPassword:
    def test_returns_encoded_password(self, monkeypatch):
        monkeypatch.setattr(getpass, "getpass", lambda prompt="": "s3cret")
        assert fenc.prompt_password(confirm_needed=False) == b"s3cret"

    def test_rejects_empty_then_accepts(self, monkeypatch):
        answers = iter(["", "good"])
        calls = []

        def fake(prompt=""):
            calls.append(prompt)
            return next(answers)

        monkeypatch.setattr(getpass, "getpass", fake)
        assert fenc.prompt_password(confirm_needed=False) == b"good"
        assert len(calls) == 2

    def test_mismatch_loops_until_match(self, monkeypatch):
        answers = iter(["aaa", "bbb", "ccc", "ccc"])
        monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
        assert fenc.prompt_password(confirm_needed=True) == b"ccc"

    def test_no_confirm_asks_once(self, monkeypatch):
        with mock.patch.object(
            getpass, "getpass", side_effect=["once"]
        ) as gp:
            assert fenc.prompt_password(confirm_needed=False) == b"once"
        assert gp.call_count == 1


class TestExceptionHandling:
    def test_keyboard_interrupt_propagates_from_run(self, tmp_path, monkeypatch):
        src = tmp_path / "a.txt"
        src.write_bytes(b"data")
        monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
        monkeypatch.setattr("builtins.input", lambda prompt="": "y")

        def raise_interrupt(*args, **kwargs):
            raise KeyboardInterrupt()

        monkeypatch.setattr(fenc, "encrypt_file", raise_interrupt)

        with pytest.raises(KeyboardInterrupt):
            fenc.run("encrypt", src)

    def test_oserror_caught_and_logged(self, tmp_path, monkeypatch, capsys):
        src = tmp_path / "a.txt"
        src.write_bytes(b"data")
        monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
        monkeypatch.setattr("builtins.input", lambda prompt="": "y")

        def raise_oserror(*args, **kwargs):
            raise OSError("disk full")

        monkeypatch.setattr(fenc, "encrypt_file", raise_oserror)

        rc = fenc.run("encrypt", src, show_progress=False)
        assert rc == fenc.EXIT_FAILURES
        err = capsys.readouterr().err
        assert "FAILED" in err
        assert "disk full" in err


class TestConfirmAction:
    @pytest.mark.parametrize("answer", ["y", "Y", "yes", "YES", " Yes ", "y\n"])
    def test_affirmative_answers(self, answer, monkeypatch):
        monkeypatch.setattr("builtins.input", lambda prompt="": answer)
        assert fenc.confirm_action(1, __import__("pathlib").Path("/x"), "encrypt", False)

    @pytest.mark.parametrize("answer", ["n", "N", "no", "", "  ", "maybe", "\n"])
    def test_negative_answers(self, answer, monkeypatch):
        monkeypatch.setattr("builtins.input", lambda prompt="": answer)
        assert not fenc.confirm_action(1, __import__("pathlib").Path("/x"), "encrypt", False)

    def test_message_contains_count_and_target(self, monkeypatch, capsys):
        from pathlib import Path

        monkeypatch.setattr("builtins.input", lambda prompt="": "y")
        fenc.confirm_action(3, Path("/some/dir"), "decrypt", False)
        out = capsys.readouterr().out
        assert "3" in out and "/some/dir" in out and "decrypt" in out


class TestProgressTracker:
    def test_tracker_renders_bar(self, tmp_path, monkeypatch):
        import io
        f1 = tmp_path / "a.txt"
        f1.write_bytes(b"x" * 100)
        f2 = tmp_path / "b.txt"
        f2.write_bytes(b"y" * 200)

        fake_stderr = io.StringIO()
        monkeypatch.setattr(fenc.sys.stderr, "isatty", lambda: True)
        monkeypatch.setattr(fenc.sys, "stderr", fake_stderr)

        tracker = fenc.ProgressTracker([f1, f2], tmp_path, "encrypt", show=True, quiet=False)
        tracker.last_update = 0
        tracker.start_file(f1)
        tracker._draw()
        tracker.finish_file(success=True, size=100)
        tracker._draw()
        tracker.start_file(f2)
        tracker._draw()
        tracker.finish_file(success=True, size=200)
        tracker._draw()
        tracker.close()

        output = fake_stderr.getvalue()
        assert "Encrypting" in output
        assert "100%" in output or "100.0%" in output
        assert "2/2" in output

    def test_tracker_shows_failed_count(self, tmp_path, monkeypatch):
        import io
        f1 = tmp_path / "a.txt"
        f1.write_bytes(b"x" * 100)
        f2 = tmp_path / "b.txt"
        f2.write_bytes(b"y" * 200)

        fake_stderr = io.StringIO()
        monkeypatch.setattr(fenc.sys.stderr, "isatty", lambda: True)
        monkeypatch.setattr(fenc.sys, "stderr", fake_stderr)

        tracker = fenc.ProgressTracker([f1, f2], tmp_path, "encrypt", show=True, quiet=False)
        tracker.last_update = 0
        tracker.start_file(f1)
        tracker._draw()
        tracker.finish_file(success=True, size=100)
        tracker._draw()
        tracker.start_file(f2)
        tracker._draw()
        tracker.finish_file(success=False, size=200)
        tracker._draw()
        tracker.close()

        output = fake_stderr.getvalue()
        assert "1 failed" in output

    def test_tracker_suppressed_when_not_tty(self, tmp_path, monkeypatch):
        import io
        f1 = tmp_path / "a.txt"
        f1.write_bytes(b"x" * 100)

        monkeypatch.setattr(fenc.sys.stderr, "isatty", lambda: False)

        fake_stderr = io.StringIO()
        monkeypatch.setattr(fenc.sys, "stderr", fake_stderr)

        tracker = fenc.ProgressTracker([f1], tmp_path, "encrypt", show=True, quiet=False)
        tracker.start_file(f1)
        tracker.finish_file(success=True, size=100)
        tracker.close()

        output = fake_stderr.getvalue()
        assert output == ""

    def test_tracker_suppressed_when_quiet(self, tmp_path, monkeypatch):
        import io
        f1 = tmp_path / "a.txt"
        f1.write_bytes(b"x" * 100)

        fake_stderr = io.StringIO()
        monkeypatch.setattr(fenc.sys.stderr, "isatty", lambda: True)
        monkeypatch.setattr(fenc.sys, "stderr", fake_stderr)

        tracker = fenc.ProgressTracker([f1], tmp_path, "encrypt", show=True, quiet=True)
        tracker.start_file(f1)
        tracker.finish_file(success=True, size=100)
        tracker.close()

        output = fake_stderr.getvalue()
        assert output == ""

    def test_tracker_handles_empty_file_list(self, tmp_path, monkeypatch):
        import io
        fake_stderr = io.StringIO()
        monkeypatch.setattr(fenc.sys.stderr, "isatty", lambda: True)
        monkeypatch.setattr(fenc.sys, "stderr", fake_stderr)

        tracker = fenc.ProgressTracker([], tmp_path, "encrypt", show=True, quiet=False)
        tracker.close()

        output = fake_stderr.getvalue()
        assert output == ""

    def test_tracker_speed_and_eta_formatting(self, tmp_path, monkeypatch):
        import io
        import time
        f1 = tmp_path / "a.txt"
        f1.write_bytes(b"x" * 1000)

        times = iter([0.0, 1.0, 1.0, 1.0, 1.0, 1.0])
        monkeypatch.setattr(time, "time", lambda: next(times))

        fake_stderr = io.StringIO()
        monkeypatch.setattr(fenc.sys.stderr, "isatty", lambda: True)
        monkeypatch.setattr(fenc.sys, "stderr", fake_stderr)

        tracker = fenc.ProgressTracker([f1], tmp_path, "encrypt", show=True, quiet=False)
        tracker.last_update = 0
        tracker.start_file(f1)
        tracker._draw()
        tracker.finish_file(success=True, size=1000)
        tracker._draw()
        tracker.close()

        output = fake_stderr.getvalue()
        assert "KB/s" in output or "B/s" in output
