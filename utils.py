"""
chrome_decryptor.utils
======================

Utility helpers: path validation and capability detection.
"""

from pathlib import Path
from typing import NamedTuple

from .exceptions import DependencyError


class Capabilities(NamedTuple):
    """Simple record of optional capability availability."""
    has_pycryptodome: bool
    has_win32crypt: bool


def detect_capabilities() -> Capabilities:
    """
    Detect which optional dependencies are available.

    Returns
    -------
    Capabilities
        NamedTuple with boolean flags:
        - has_pycryptodome: True if pycryptodome's Crypto.Cipher.AES is importable.
        - has_win32crypt: True if win32crypt (pypiwin32) is importable.
    """
    try:
        from Crypto.Cipher import AES  # type: ignore
        has_pycryptodome = True
    except Exception:
        has_pycryptodome = False

    try:
        import win32crypt  # type: ignore
        has_win32crypt = True
    except Exception:
        has_win32crypt = False

    return Capabilities(has_pycryptodome=has_pycryptodome, has_win32crypt=has_win32crypt)


def validate_user_profile_dir(path: Path) -> Path:
    """
    Ensure the given path exists and is a directory.

    Parameters
    ----------
    path : Path
        Candidate path.

    Returns
    -------
    Path
        Resolved Path (absolute) if valid.

    Raises
    ------
    DependencyError
        If the path does not exist or is not a directory.
    """
    p = path.expanduser().resolve()
    if not p.exists() or not p.is_dir():
        raise DependencyError(f"User profile path is invalid or missing: {p!s}")
    return p
