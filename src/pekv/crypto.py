# src/pekv/crypto.py
from __future__ import annotations


import json
import os
from base64 import urlsafe_b64encode, urlsafe_b64decode
from dataclasses import dataclass
from typing import Final


from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# scrypt params: good security/latency tradeoff for CLI utilities
_SCRYPT_N: Final[int] = 2**15
_SCRYPT_R: Final[int] = 8
_SCRYPT_P: Final[int] = 1
_KEY_LEN: Final[int] = 32  # 256-bit AES key
_NONCE_LEN: Final[int] = 12  # AES-GCM standard
_SALT_LEN: Final[int] = 16


@dataclass
class Envelope:
    """
    A container for encrypted data and associated metadata.
    """

    v: int
    kdf: str
    salt: bytes
    nonce: bytes
    ct: bytes  # ciphertext (includes GCM tag)

    def to_bytes(self) -> bytes:
        """
        Return the JSON representation of the envelope as bytes.
        """
        obj = {
            "v": self.v,
            "kdf": self.kdf,
            "salt": urlsafe_b64encode(self.salt).decode(),
            "nonce": urlsafe_b64encode(self.nonce).decode(),
            "ct": urlsafe_b64encode(self.ct).decode(),
        }
        return json.dumps(obj, separators=(",", ":")).encode()

    @staticmethod
    def from_bytes(data: bytes) -> Envelope:
        """
        Receive the JSON representation of the envelope
        as bytes and return the Envelope object.
        """
        obj = json.loads(data.decode())
        return Envelope(
            v=obj["v"],
            kdf=obj["kdf"],
            salt=urlsafe_b64decode(obj["salt"]),
            nonce=urlsafe_b64decode(obj["nonce"]),
            ct=urlsafe_b64decode(obj["ct"]),
        )


def _derive_key(password: str, *, salt: bytes) -> bytes:
    """
    Derive a key from the given password and salt using scrypt.
    """
    kdf = Scrypt(
        salt=salt,
        length=_KEY_LEN,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt(plaintext: bytes, password: str) -> bytes:
    """
    Encrypt plaintext using AES-256-GCM with scrypt-derived key.
    Returns a JSON envelope as bytes
    """
    salt = os.urandom(_SALT_LEN)
    key = _derive_key(password, salt=salt)
    aes = AESGCM(key)
    nonce = os.urandom(_NONCE_LEN)
    ct = aes.encrypt(nonce, plaintext, associated_data=None)
    env = Envelope(v=1, kdf="scrypt", salt=salt, nonce=nonce, ct=ct)
    return env.to_bytes()


def decrypt(envelope_bytes: bytes, password: str) -> bytes:
    """
    Decrypt an envelope using AES-256-GCM with scrypt-derived key.
    """
    env = Envelope.from_bytes(envelope_bytes)
    if env.kdf != "scrypt":
        raise ValueError(f"Unsupported KDF: {env.kdf}")
    key = _derive_key(password, salt=env.salt)
    aes = AESGCM(key)
    try:
        return aes.decrypt(env.nonce, env.ct, associated_data=None)
    except Exception as e:
        raise ValueError(
            "Decryption failed. Possibly wrong password or corrupted data."
        ) from e
