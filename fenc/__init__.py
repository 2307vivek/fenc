"""fenc — password-based encryption for single files or entire folder trees."""

from .cli import (
    EXIT_ABORTED,
    EXIT_FAILURES,
    EXIT_OK,
    collect_files,
    confirm_action,
    get_version,
    main,
    prompt_password,
    run,
)
from .crypto import (
    ENC_SUFFIX,
    KEY_ITERATIONS,
    KEY_SIZE,
    SALT_SIZE,
    TMP_SUFFIX,
    ProcessingError,
    WrongPassword,
    decrypt_file,
    derive_key,
    encrypt_file,
    verify_roundtrip,
)
from .progress import ProgressTracker

__version__ = get_version()

__all__ = [
    "ENC_SUFFIX",
    "EXIT_ABORTED",
    "EXIT_FAILURES",
    "EXIT_OK",
    "KEY_ITERATIONS",
    "KEY_SIZE",
    "SALT_SIZE",
    "TMP_SUFFIX",
    "ProcessingError",
    "ProgressTracker",
    "WrongPassword",
    "__version__",
    "collect_files",
    "confirm_action",
    "decrypt_file",
    "derive_key",
    "encrypt_file",
    "get_version",
    "main",
    "prompt_password",
    "run",
    "verify_roundtrip",
]
