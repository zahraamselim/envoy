"""
Cryptographic primitives for envoy.

    key   = derive_key(password, salt)  # Argon2id KDF
    token = encrypt(data, key)          # ChaCha20-Poly1305 AEAD
    data  = decrypt(token, key)         # raises InvalidTag on tamper/wrong key
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

_NONCE_LEN = 12  # RFC 8439 §2.3
_KEY_LEN = 32  # ChaCha20-Poly1305 key size
_ARGON2_MEMORY_KIB = 256 * 1024  # 256 MiB
_ARGON2_ITERATIONS = 1
_ARGON2_LANES = 1


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte key from password and salt via Argon2id.

    Never stored — derived fresh on every invocation.
    """
    kdf = Argon2id(
        salt=salt,
        length=_KEY_LEN,
        iterations=_ARGON2_ITERATIONS,
        lanes=_ARGON2_LANES,
        memory_cost=_ARGON2_MEMORY_KIB,
    )
    return kdf.derive(password.encode())


def encrypt(data: bytes, key: bytes) -> bytes:
    """Encrypt and authenticate data. Returns nonce || ciphertext || tag."""
    nonce = os.urandom(_NONCE_LEN)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, data, associated_data=None)
    return nonce + ciphertext


def decrypt(token: bytes, key: bytes) -> bytes:
    """Decrypt and verify token. Raises InvalidTag on failure."""
    nonce, ciphertext = token[:_NONCE_LEN], token[_NONCE_LEN:]
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, associated_data=None)
