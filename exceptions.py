"""
chrome_decryptor.exceptions
===========================

Custom exception hierarchy for the chrome_decryptor package.
"""

from typing import Optional


class ChromeDecryptorError(Exception):
    """
    Base exception class for all errors raised by chrome_decryptor.

    Catch this exception to handle any library-specific issue.
    """


class DependencyError(ChromeDecryptorError):
    """
    Raised when a required optional dependency (e.g. pycryptodome or win32crypt)
    is missing or insufficient for the requested operation.
    """


class LocalStateError(ChromeDecryptorError):
    """Raised when Chrome's Local State cannot be read or parsed."""


class MasterKeyError(ChromeDecryptorError):
    """Raised when extraction/decryption of the Chrome master key fails."""


class CookieDBError(ChromeDecryptorError):
    """Raised when the Cookies SQLite DB cannot be opened or lacks required schema."""


class DecryptionError(ChromeDecryptorError):
    """Raised when an individual cookie value cannot be decrypted."""


class TempResourceError(ChromeDecryptorError):
    """Raised on temporary file/directory creation or cleanup failures."""
