"""
Encrypted store for envoy.

    ~/.envoy/salt       16-byte random salt, not secret
    ~/.envoy/store.enc  nonce || ciphertext || tag
"""

import json
import os
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidTag

from envoy.crypto import decrypt, encrypt

STORE_DIR = Path.home() / ".envoy"
SALT_FILE = STORE_DIR / "salt"
STORE_FILE = STORE_DIR / "store.enc"

SALT_LEN = 16


class StoreError(Exception):
    """Store-level failure the CLI should surface cleanly."""


class WrongPasswordError(StoreError):
    """Decryption failed — wrong password or corrupted store."""


def init_store(prompt_fn=input) -> bytes:
    """Create ~/.envoy/ and generate a fresh salt.

    Prompts before overwriting an existing store. Returns the raw salt
    so the caller can derive a key immediately without re-reading disk.
    """
    if STORE_DIR.exists():
        answer = prompt_fn(
            "~/.envoy/ already exists. Reinitialise and erase all secrets? [y/N] "
        )
        if answer.strip().lower() != "y":
            raise StoreError("Aborted.")

    STORE_DIR.mkdir(mode=0o700, exist_ok=True)

    salt = os.urandom(SALT_LEN)
    SALT_FILE.write_bytes(salt)
    SALT_FILE.chmod(0o600)

    return salt


def read_salt() -> bytes:
    """Read salt from disk. Raises StoreError if uninitialised."""
    if not SALT_FILE.exists():
        raise StoreError("Store not initialised. Run `envoy init` first.")
    return SALT_FILE.read_bytes()


def load_store(key: bytes) -> dict:
    """Decrypt and parse the store. Raises WrongPasswordError on auth failure."""
    if not STORE_FILE.exists():
        raise StoreError("Store not initialised. Run `envoy init` first.")
    try:
        plaintext = decrypt(STORE_FILE.read_bytes(), key)
    except InvalidTag:
        raise WrongPasswordError("Wrong password or corrupted store.")
    return json.loads(plaintext)


def save_store(data: dict, key: bytes) -> None:
    """Serialise, encrypt, and atomically write the store."""
    token = encrypt(json.dumps(data).encode(), key)
    # Write to .tmp then rename — rename(2) is atomic on Linux.
    tmp = STORE_FILE.with_suffix(".tmp")
    tmp.write_bytes(token)
    tmp.chmod(0o600)
    tmp.rename(STORE_FILE)


def get_key(name: str, key: bytes) -> str:
    """Return the value for name, or raise StoreError if absent."""
    data = load_store(key)
    if name not in data:
        raise StoreError(f"No secret named '{name}'.")
    return data[name]


def set_key(name: str, value: str, key: bytes) -> None:
    """Write value under name, overwriting any existing entry."""
    data = load_store(key)
    data[name] = value
    save_store(data, key)


def delete_key(name: str, key: bytes) -> None:
    """Remove name from the store, or raise StoreError if absent."""
    data = load_store(key)
    if name not in data:
        raise StoreError(f"No secret named '{name}'.")
    del data[name]
    save_store(data, key)


def rotate_store(old_key: bytes, new_salt: bytes, new_key: bytes) -> None:
    """Re-encrypt the store under new_key with new_salt."""
    data = load_store(old_key)
    SALT_FILE.write_bytes(new_salt)
    save_store(data, new_key)


def run(names: list[str], key: bytes, cmd: list[str]) -> int:
    """Inject named secrets into cmd's environment and exec it.

    Secrets are passed only via the child process environment — they never
    touch disk or the parent shell. Returns the child's exit code.
    """
    data = load_store(key)

    missing = [n for n in names if n not in data]
    if missing:
        raise StoreError(f"Secret(s) not found: {', '.join(missing)}")

    env = {**os.environ, **{name: data[name] for name in names}}
    return subprocess.run(cmd, env=env).returncode
