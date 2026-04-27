import os
import base64
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken


_fernet: Optional[Fernet] = None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        key = os.environ.get("CREDENTIAL_ENC_KEY")
        if not key:
            raise RuntimeError("CREDENTIAL_ENC_KEY environment variable not set")
        try:
            _fernet = Fernet(key.encode() if isinstance(key, str) else key)
        except Exception as e:
            raise RuntimeError(f"Invalid CREDENTIAL_ENC_KEY: {e}")
    return _fernet


def encrypt_secret(plaintext: str) -> str:
    fernet = _get_fernet()
    encrypted = fernet.encrypt(plaintext.encode("utf-8"))
    return base64.urlsafe_b64encode(encrypted).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    fernet = _get_fernet()
    try:
        encrypted = base64.urlsafe_b64decode(ciphertext.encode("utf-8"))
        return fernet.decrypt(encrypted).decode("utf-8")
    except InvalidToken:
        raise ValueError("Failed to decrypt secret: invalid token or key")


def generate_key() -> str:
    return Fernet.generate_key().decode("utf-8")
