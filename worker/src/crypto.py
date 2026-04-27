import os
import base64
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken


_fernet: Optional[Fernet] = None


class CryptoError(Exception):
    pass


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        key = os.environ.get("CREDENTIAL_ENC_KEY")
        if not key:
            raise CryptoError("CREDENTIAL_ENC_KEY environment variable not set")
        try:
            _fernet = Fernet(key.encode() if isinstance(key, str) else key)
        except Exception as e:
            raise CryptoError(f"Invalid CREDENTIAL_ENC_KEY: {e}")
    return _fernet


def decrypt_secret(ciphertext: str) -> str:
    fernet = _get_fernet()
    try:
        encrypted = base64.urlsafe_b64decode(ciphertext.encode("utf-8"))
        return fernet.decrypt(encrypted).decode("utf-8")
    except InvalidToken:
        raise CryptoError("Failed to decrypt secret: invalid token or key")
    except Exception as e:
        raise CryptoError(f"Decryption failed: {e}")
