"""
chrome_decryptor.decryptor
==========================

Core functions to extract and decrypt Chrome encrypted values.

This module provides:
- read_local_state_encrypted_key: reads the Local State JSON and returns the
  base64-decoded encrypted_key bytes (with DPAPI prefix removed if present).
- decrypt_master_key_dpapi: decrypts the encrypted key using Windows DPAPI.
- decrypt_chrome_value: decrypts a cookie value (AES-GCM v10 or DPAPI fallback).

All public functions raise module-specific exceptions from chrome_decryptor.exceptions.
"""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path
from typing import Optional, Tuple

from .exceptions import (
    DependencyError,
    LocalStateError,
    MasterKeyError,
    DecryptionError,
)
from .utils import detect_capabilities

# Constants
_CHROME_V10_PREFIX = b"v10"
_DPAPI_PREFIX = b"DPAPI"
_GCM_NONCE_SIZE = 12
_GCM_TAG_SIZE = 16

logger = logging.getLogger(__name__)


def read_local_state_encrypted_key(local_state_path: Path) -> bytes:
    """
    Read Chrome's 'Local State' JSON and return the base64-decoded encrypted_key.

    The function strips a leading DPAPI prefix if present.

    Parameters
    ----------
    local_state_path : Path
        Path to Chrome's Local State file.

    Returns
    -------
    bytes
        The encrypted key bytes (still encrypted with DPAPI).

    Raises
    ------
    LocalStateError
        If file access or parsing fails or if expected keys are missing.
    """
    if not local_state_path.is_file():
        raise LocalStateError(f"Local State not found: {local_state_path}")

    try:
        with local_state_path.open("r", encoding="utf-8") as fh:
            local_state = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise LocalStateError(f"Failed to read/parse Local State: {exc}") from exc

    try:
        encrypted_key_b64 = local_state["os_crypt"]["encrypted_key"]
    except KeyError as exc:
        raise LocalStateError("Local State does not contain os_crypt.encrypted_key") from exc

    try:
        enc_key = base64.b64decode(encrypted_key_b64)
    except (TypeError, ValueError) as exc:
        raise LocalStateError("Local State encrypted_key is not valid base64") from exc

    if enc_key.startswith(_DPAPI_PREFIX):
        enc_key = enc_key[len(_DPAPI_PREFIX) :]

    return bytes(enc_key)


def decrypt_master_key_dpapi(encrypted_key: bytes) -> bytes:
    """
    Decrypt the Local State encrypted key using Windows DPAPI (win32crypt).

    Parameters
    ----------
    encrypted_key : bytes
        Encrypted key as returned from read_local_state_encrypted_key.

    Returns
    -------
    bytes
        Decrypted master key suitable for AES operations.

    Raises
    ------
    MasterKeyError
        If win32crypt is not available or DPAPI decryption fails.
    """
    caps = detect_capabilities()
    if not caps.has_win32crypt:
        raise MasterKeyError("win32crypt (DPAPI) is not available on this system")

    try:
        import win32crypt  # lazy import to allow tests to mock detect_capabilities
    except Exception as exc:  # pragma: no cover - defensive
        raise MasterKeyError("win32crypt could not be imported") from exc

    try:
        decrypted = win32crypt.CryptUnprotectData(encrypted_key, None, None, None, 0)[1]
    except OSError as exc:
        raise MasterKeyError("DPAPI CryptUnprotectData failed") from exc

    if not isinstance(decrypted, (bytes, bytearray)):
        raise MasterKeyError("DPAPI returned unexpected type for decrypted master key")

    return bytes(decrypted)


def decrypt_chrome_value(encrypted_value: bytes, master_key: Optional[bytes]) -> str:
    """
    Decrypt a single Chrome cookie/encrypted value.

    Behavior:
      - If `encrypted_value` starts with b'v10' it is treated as AES-GCM:
        format: b'v10' + 12-byte nonce + ciphertext + 16-byte tag.
        Requires pycryptodome and a valid master_key.
      - Otherwise, fallback to DPAPI via win32crypt.CryptUnprotectData.

    The resulting plaintext bytes are decoded with 'utf-8' and errors='replace'
    to avoid raising on invalid byte sequences. This preserves output while
    guaranteeing the function returns a string.

    Parameters
    ----------
    encrypted_value : bytes
        The raw blob read from Chrome's cookies/login DB.
    master_key : Optional[bytes]
        The decrypted master AES key, or None if unavailable.

    Returns
    -------
    str
        Decrypted string (possibly with replacement characters if decoding fails).

    Raises
    ------
    DependencyError
        If required cryptographic libraries are missing.
    DecryptionError
        If decryption fails (auth tag mismatch, DPAPI failure, etc.).
    """
    if not encrypted_value:
        return ""

    caps = detect_capabilities()

    # AES-GCM path (v10)
    if encrypted_value.startswith(_CHROME_V10_PREFIX):
        if not caps.has_pycryptodome:
            raise DependencyError("pycryptodome is required to decrypt v10 AES-GCM blobs")

        if master_key is None:
            raise DecryptionError("Master key is required to decrypt v10 AES-GCM blobs")

        try:
            from Crypto.Cipher import AES  # local import
        except Exception as exc:
            raise DependencyError("pycryptodome import failed") from exc

        nonce = encrypted_value[3 : 3 + _GCM_NONCE_SIZE]
        if len(nonce) != _GCM_NONCE_SIZE:
            raise DecryptionError(f"Unexpected nonce size: {len(nonce)}")

        ciphertext_and_tag = encrypted_value[3 + _GCM_NONCE_SIZE :]
        if len(ciphertext_and_tag) < _GCM_TAG_SIZE:
            raise DecryptionError("Encrypted payload too short to contain GCM tag")

        ciphertext = ciphertext_and_tag[:-_GCM_TAG_SIZE]
        tag = ciphertext_and_tag[-_GCM_TAG_SIZE :]

        try:
            cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        except (ValueError, KeyError) as exc:
            # ValueError generally means authentication failed or wrong key
            raise DecryptionError("AES-GCM decrypt_and_verify failed (authentication error)") from exc

        return plaintext.decode("utf-8", errors="replace")

    # DPAPI fallback
    if not caps.has_win32crypt:
        raise DependencyError("win32crypt (DPAPI) is required for non-v10 encrypted blobs")

    try:
        import win32crypt  # lazy import
    except Exception as exc:  # pragma: no cover - defensive
        raise DependencyError("win32crypt import failed") from exc

    try:
        dec = win32crypt.CryptUnprotectData(encrypted_value, None, None, None, 0)[1]
    except OSError as exc:
        raise DecryptionError("DPAPI CryptUnprotectData failed") from exc

    if isinstance(dec, (bytes, bytearray)):
        return bytes(dec).decode("utf-8", errors="replace")
    return str(dec)
