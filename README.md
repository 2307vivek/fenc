# fenc

Password-based encryption for single files or entire folder trees, from the terminal.

`fenc` recursively encrypts every file in a folder (or one file at a time) using
AES-based authenticated encryption. Files are transformed in place: `report.pdf`
becomes `report.pdf.enc`, and the original is removed only after the ciphertext
has been verified with a full decrypt round-trip.

## Features

- **Strong crypto**: Fernet (AES-128-CBC + HMAC-SHA256), keys derived from your
  password with PBKDF2-HMAC-SHA256 at 600,000 iterations
- **Per-file salt**: every file gets its own random salt and key — identical
  files produce unrelated ciphertexts
- **Recursive**: subfolders are processed automatically; structure is preserved
- **Idempotent**: encrypt skips anything already ending in `.enc`, so re-running
  is always safe; decrypt only touches `.enc` files
- **Fail-safe**: writes go through a temp file + atomic rename; a failure on one
  file never stops the others — failures are logged by name and summarized
- **Overwrite protection**: refuses to clobber an existing `.enc` or plaintext
  target
- **Single files too**: point it at a file instead of a folder

## Install

From a shared wheel (recommended for recipients):

```bash
pipx install ./fenc-1.0.0-py3-none-any.whl
# or, without pipx:
pip install --user ./fenc-1.0.0-py3-none-any.whl
```

From a git checkout / repository:

```bash
pipx install git+https://example.com/you/fenc.git
```

From source:

```bash
pip install .
```

Requires Python 3.10+ on Linux.

## Usage

```bash
fenc encrypt <file-or-folder>
fenc decrypt <file-or-folder>
```

Examples:

```bash
fenc encrypt ~/documents        # every file under ~/documents -> *.enc
fenc decrypt ~/documents        # restore them all
fenc encrypt secret.txt         # single file -> secret.txt.enc
fenc decrypt secret.txt.enc     # back to secret.txt
```

You will be prompted for a password (confirmed when encrypting). Nothing is
ever written to disk or shell history.

### Exit codes

| Code | Meaning                                   |
|------|-------------------------------------------|
| 0    | Success (or nothing to do)                |
| 1    | Aborted by user / interrupted             |
| 3    | Completed, but some files failed (logged) |

## Security notes

- The password is never stored anywhere; losing it means the data is gone.
- Anyone holding an `.enc` file can attempt offline guessing. Use a long
  passphrase — four or five random words beats short "complex" passwords.
- Encrypted file format: `[16-byte salt][Fernet token]`. The salt is not
  secret; it only makes each file's key unique.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e . pytest
.venv/bin/pytest tests -v
```

Rebuild distributables after changes:

```bash
.venv/bin/pip install build
.venv/bin/python -m build
```
