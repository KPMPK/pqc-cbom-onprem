import base64
import hashlib
import os
import secrets
from pathlib import Path
from cryptography.fernet import Fernet


def _load_or_create_standalone_secret() -> str:
    data_dir = Path(os.getenv("PQC_DATA_DIR", "/data"))
    candidates = [data_dir / ".standalone_secret", Path("/tmp/.pqc_standalone_secret")]
    for path in candidates:
        try:
            if path.exists():
                val = path.read_text(encoding="utf-8").strip()
                if len(val) >= 32:
                    return val
        except OSError:
            continue
    generated = secrets.token_hex(32)
    for path in candidates:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(generated, encoding="utf-8")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return generated
        except OSError:
            continue
    return generated


def _load_secret() -> str:
    value = os.getenv("RECON_KEY_SECRET", "") or os.getenv("ADMIN_SESSION_SECRET", "")
    secret_path = os.getenv("ADMIN_SESSION_SECRET_FILE", "")
    if not value and secret_path:
        try:
            value = Path(secret_path).read_text(encoding="utf-8").strip()
        except OSError:
            value = ""
    return value or _load_or_create_standalone_secret()


def _get_fernet() -> Fernet:
    # Derive a 32-byte url-safe base64 key from the session secret
    secret = _load_secret()
    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())
    return Fernet(key)


def encrypt_key(plain_key: str) -> str:
    if not plain_key:
        return ""
    f = _get_fernet()
    return f.encrypt(plain_key.encode()).decode('utf-8')

def decrypt_key(encrypted_key: str) -> str:
    if not encrypted_key:
        return ""
    f = _get_fernet()
    try:
        return f.decrypt(encrypted_key.encode()).decode('utf-8')
    except Exception:
        return ""
