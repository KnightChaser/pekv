# src/pekv/storage.py
from __future__ import annotations

import csv
import io
import os
from pathlib import Path
from typing import List, Tuple

from . import crypto

# NOTE: I designed the program to manage each user's Key-Value
# data at ~/.pekv, directly under the home directory.
DEFAULT_PATH = Path.home() / ".pekv"
CSV_HEADER = "key,value\n"


def ensure_permissions(path: Path) -> None:
    """
    Ensure that the given path's file has permissions set to 600 (rw-------).
    """
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def create_encrypted_store(path: Path, password: str) -> None:
    """
    Create a new encrypted CSV with only the header line.
    """
    plaintext = CSV_HEADER.encode("utf-8")
    blob = crypto.encrypt(plaintext, password)

    # Atomic write, restrict permissions
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, path)
    ensure_permissions(path)


def read_decrypted_rows(path: Path, password: str) -> List[Tuple[str, str]]:
    """
    Read and decrypt the CSV file, returning a list of (key, value) pairs.
    """
    blob = path.read_bytes()
    plaintext = crypto.decrypt(blob, password)
    text = plaintext.decode("utf-8")

    # parse CSV
    buf = io.StringIO(text)
    reader = csv.reader(buf)
    rows = list(reader)
    if not rows or rows[0] != ["key", "value"]:
        raise ValueError("Invalid store format: missing header 'key,value'")

    # return data rows (skip header)
    # NOTE: It will be a list of pair (key, value).
    return [tuple(r) for r in rows[1:] if r]  # type: ignore


def write_rows_encrypted(
    path: Path, password: str, rows: List[Tuple[str, str]]
) -> None:
    """
    Receive a list of (key, value) pairs and write them to the encrypted CSV file.
    """
    # rebuild CSV text
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["key", "value"])
    for k, v in rows:
        writer.writerow([k, v])
    plaintext = buf.getvalue().encode("utf-8")
    blob = crypto.encrypt(plaintext, password)

    # Atomic write, restrict permissions
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, path)
    ensure_permissions(path)
