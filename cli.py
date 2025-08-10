"""
chrome_decryptor.cli
====================

Command-line interface for the chrome_decryptor package.

This CLI is minimal and intended for local auditing use only.
"""

from __future__ import annotations

import argparse
import csv
import logging
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Optional

from .decryptor import (
    read_local_state_encrypted_key,
    decrypt_master_key_dpapi,
    decrypt_chrome_value,
)
from .exceptions import (
    ChromeDecryptorError,
    LocalStateError,
    MasterKeyError,
    CookieDBError,
    DecryptionError,
)
from .utils import detect_capabilities, validate_user_profile_dir

logger = logging.getLogger(__name__)


def parse_args() -> argparse.Namespace:
    """
    Parse command-line arguments.

    Returns
    -------
    argparse.Namespace
        Parsed args with attributes:
        - profile: profile directory name (Default)
        - user_profile: path to user's root (USERPROFILE)
        - output: path to CSV output (default stdout)
        - show_values: whether to include decrypted values
        - verbose: enable debug logs
    """
    parser = argparse.ArgumentParser(description="Chrome cookies decryptor (Windows audit tool).")
    parser.add_argument("--profile", "-p", default="Default", help="Chrome profile name (Default, Profile 1, ...)")
    parser.add_argument(
        "--user-profile",
        "-u",
        default=os.environ.get("USERPROFILE", str(Path.home())),
        help="Root user profile path (default: USERPROFILE on Windows).",
    )
    parser.add_argument("--output", "-o", default=None, help="CSV output file path (defaults to stdout).")
    parser.add_argument("--show-values", action="store_true", help="Include decrypted cookie values in output.")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose debug logging.")
    return parser.parse_args()


def _build_paths(user_profile: Path, profile: str) -> tuple[Path, Path]:
    """
    Build the Local State and Cookies DB paths for the given user/profile.
    """
    user_profile = user_profile.expanduser().resolve()
    userdata_root = user_profile / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
    local_state_path = userdata_root / "Local State"
    cookies_db_path = userdata_root / profile / "Network" / "Cookies"
    return local_state_path, cookies_db_path


def main() -> int:
    """Entry point for the CLI. Returns an exit code."""
    args = parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s: %(message)s")
    caps = detect_capabilities()
    if not caps.has_pycryptodome:
        logger.warning("pycryptodome not available: AES-GCM (v10) decryption will not work.")
    if not caps.has_win32crypt:
        logger.warning("win32crypt not available: DPAPI-based decryption will not work.")

    try:
        user_profile = validate_user_profile_dir(Path(args.user_profile))
    except Exception as exc:
        logger.error("Invalid user-profile path: %s", exc)
        return 2

    local_state, cookies_db = _build_paths(user_profile, args.profile)
    logger.debug("Local State path: %s", local_state)
    logger.debug("Cookies DB path: %s", cookies_db)

    # Try to read encrypted master key (if present)
    master_key: Optional[bytes] = None
    try:
        enc_key = read_local_state_encrypted_key(local_state)
        try:
            master_key = decrypt_master_key_dpapi(enc_key)
            logger.debug("Master key extracted via DPAPI.")
        except MasterKeyError as mk_err:
            logger.warning("Master key DPAPI decryption failed: %s. Proceeding without master key.", mk_err)
            master_key = None
    except LocalStateError as ls_err:
        logger.info("Local State not readable or missing: %s. Proceeding without master key.", ls_err)
        master_key = None

    # Copy DB into temp directory
    tmp_dir = None
    tmp_db_path = None
    csv_file = None
    try:
        if not cookies_db.exists():
            logger.error("Cookies DB does not exist: %s", cookies_db)
            return 3

        tmp_dir = Path(shutil.mkdtemp(prefix="chrome_cookies_"))
        tmp_db_path = tmp_dir / "Cookies_copy.db"
        shutil.copy2(cookies_db, tmp_db_path)

        conn = sqlite3.connect(f"file:{tmp_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        try:
            cur.execute("SELECT host_key, name, encrypted_value FROM cookies")
        except sqlite3.Error as exc:
            raise CookieDBError(f"Cookies DB query failed: {exc}") from exc

        # Setup CSV output
        if args.output:
            csv_file = open(args.output, "w", newline="", encoding="utf-8")
            writer = csv.writer(csv_file)
            header = ["host_key", "name"]
            if args.show_values:
                header.append("value")
            writer.writerow(header)
        else:
            writer = None

        for row in cur.fetchall():
            host = row["host_key"]
            name = row["name"]
            ev = row["encrypted_value"]
            # normalize memoryview -> bytes
            if isinstance(ev, memoryview):
                ev = ev.tobytes()
            try:
                value = decrypt_chrome_value(ev, master_key)
            except DecryptionError:
                logger.debug("Decryption failed for %s @ %s", name, host, exc_info=True)
                value = ""
            if writer:
                r = [host, name]
                if args.show_values:
                    r.append(value)
                writer.writerow(r)
            else:
                if args.show_values:
                    print(f"{host} - {name} = {value}")
                else:
                    print(f"{host} - {name}")

        cur.close()
        conn.close()
        logger.info("Completed cookie extraction.")
        return 0

    except ChromeDecryptorError as cde:
        logger.error("Operation failed: %s", cde)
        return 4
    except Exception as exc:  # unexpected
        logger.exception("Unexpected error: %s", exc)
        return 5
    finally:
        try:
            if csv_file:
                csv_file.close()
        except Exception:
            logger.debug("Failed to close output file cleanly", exc_info=True)
        if tmp_dir and tmp_dir.exists():
            try:
                shutil.rmtree(tmp_dir)
            except Exception:
                logger.debug("Failed to remove temp directory %s", tmp_dir, exc_info=True)
