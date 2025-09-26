# src/pekv/core.py
from __future__ import annotations

import sys
from getpass import getpass
from pathlib import Path

from .storage import DEFAULT_PATH, create_encrypted_store, read_decrypted_rows

WARNING = (
    "Once your password is set, there is NO recovery. If you forget it, your data is unrecoverable.\n"
    "The only way to proceed is to delete the storage file and start over."
)


def _prompt_new_password() -> str:
    """
    A helper function to prompt the user to set a new password.
    Password must be:
        - At least 8 characters long
        - Must be confirmed by entering it twice
    """
    print("\n🔐 Set a password for pekv")
    print(WARNING)
    while True:
        p1 = getpass("Password: ")
        if len(p1) < 8:
            print("Password must be at least 8 characters long. Please try again.")
            continue
        p2 = getpass("Confirm Password: ")
        if p1 != p2:
            print("Passwords do not match. Please try again.")
            continue
        return p1


def _prompt_password() -> str:
    """
    A helper function to ask the user for their password.
    """
    return getpass("Password: ")


def run(path: Path | None = None) -> None:
    store_path = path or DEFAULT_PATH

    if not store_path.exists():
        print(f"Creating new pekv store at {store_path}")
        pw = _prompt_new_password()
        create_encrypted_store(store_path, pw)
        print("store created and encrypted with your password.")
        return

    # Open existing
    print(f"Opening store at {store_path}")
    pw = _prompt_password()
    try:
        rows = read_decrypted_rows(store_path, pw)
    except Exception as e:
        print(str(e))
        sys.exit(1)

    if not rows:
        print("(empty)")
        return

    # show contents
    width_k = max(len("key"), *(len(k) for k, _ in rows))
    width_v = max(len("value"), *(len(v) for _, v in rows))
    print(f"{'key'.ljust(width_k)} | {'value'.ljust(width_v)}")
    print(f"{'-' * width_k}-+-{'-' * width_v}")
    for k, v in rows:
        print(f"{k.ljust(width_k)} | {v}")
