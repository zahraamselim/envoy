"""Tests for envoy.crypto — key derivation, encryption, and decryption."""

import os

import pytest
from cryptography.exceptions import InvalidTag

from envoy.crypto import _KEY_LEN, _NONCE_LEN, decrypt, derive_key, encrypt

SALT = os.urandom(16)
PASSWORD = "correct-horse-battery-staple"
PLAINTEXT = b'{"STRIPE_KEY": "sk_live_abc123"}'


@pytest.fixture(scope="module")
def key():
    return derive_key(PASSWORD, SALT)


@pytest.fixture(scope="module")
def token(key):
    return encrypt(PLAINTEXT, key)


# derive_key


def test_derive_key_returns_bytes(key):
    assert isinstance(key, bytes)


def test_derive_key_length(key):
    assert len(key) == _KEY_LEN, f"expected {_KEY_LEN} bytes, got {len(key)}"


def test_derive_key_is_deterministic():
    assert derive_key(PASSWORD, SALT) == derive_key(PASSWORD, SALT)


def test_derive_key_different_salts_produce_different_keys():
    assert derive_key(PASSWORD, os.urandom(16)) != derive_key(PASSWORD, os.urandom(16))


def test_derive_key_different_passwords_produce_different_keys():
    assert derive_key("password-one", SALT) != derive_key("password-two", SALT)


# encrypt


def test_encrypt_returns_bytes(token):
    assert isinstance(token, bytes)


def test_encrypt_token_length(token):
    expected = _NONCE_LEN + len(PLAINTEXT) + 16  # nonce + ciphertext + tag
    assert len(token) == expected, f"expected {expected} bytes, got {len(token)}"


def test_encrypt_fresh_nonce_per_call(key):
    t1, t2 = encrypt(PLAINTEXT, key), encrypt(PLAINTEXT, key)
    assert t1[:_NONCE_LEN] != t2[:_NONCE_LEN]
    assert t1 != t2


def test_encrypt_ciphertext_differs_from_plaintext(token):
    assert token[_NONCE_LEN:-16] != PLAINTEXT


# decrypt


def test_decrypt_roundtrip(key, token):
    assert decrypt(token, key) == PLAINTEXT


def test_decrypt_wrong_key_raises(token):
    with pytest.raises(InvalidTag):
        decrypt(token, derive_key("wrong-password", SALT))


def test_decrypt_tampered_ciphertext_raises(key, token):
    tampered = bytearray(token)
    tampered[_NONCE_LEN] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt(bytes(tampered), key)


def test_decrypt_tampered_tag_raises(key, token):
    tampered = bytearray(token)
    tampered[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt(bytes(tampered), key)


def test_decrypt_tampered_nonce_raises(key, token):
    tampered = bytearray(token)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt(bytes(tampered), key)


def test_decrypt_empty_token_raises(key):
    with pytest.raises(Exception):
        decrypt(b"", key)
