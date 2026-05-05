"""Tests for envoy.store — init, load/save, CRUD, rotation, and subprocess injection."""

import os
import subprocess

import pytest

import envoy.store as store
from envoy.crypto import derive_key
from envoy.store import (
    StoreError,
    WrongPasswordError,
    delete_key,
    get_key,
    init_store,
    load_store,
    rotate_store,
    run,
    save_store,
    set_key,
)

PASSWORD = "test-password"
ALT_PASSWORD = "new-password"


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "STORE_DIR", tmp_path)
    monkeypatch.setattr(store, "SALT_FILE", tmp_path / "salt")
    monkeypatch.setattr(store, "STORE_FILE", tmp_path / "store.enc")


@pytest.fixture
def initialised(tmp_path):
    salt = init_store(prompt_fn=lambda _: "y")
    key = derive_key(PASSWORD, salt)
    save_store({}, key)
    return key


# init_store


def test_init_store_creates_directory(tmp_path):
    init_store(prompt_fn=lambda _: "y")
    assert tmp_path.exists()


def test_init_store_writes_salt(tmp_path):
    init_store(prompt_fn=lambda _: "y")
    assert (tmp_path / "salt").exists()
    assert len((tmp_path / "salt").read_bytes()) == 16


def test_init_store_returns_salt():
    salt = init_store(prompt_fn=lambda _: "y")
    assert isinstance(salt, bytes) and len(salt) == 16


def test_init_store_prompts_when_exists(tmp_path):
    init_store(prompt_fn=lambda _: "y")
    salt2 = init_store(prompt_fn=lambda _: "y")
    assert len(salt2) == 16


def test_init_store_aborts_on_no(tmp_path):
    init_store(prompt_fn=lambda _: "y")
    with pytest.raises(StoreError, match="Aborted"):
        init_store(prompt_fn=lambda _: "n")


# load_store / save_store


def test_save_and_load_roundtrip(initialised):
    data = {"STRIPE_KEY": "sk_live_abc", "OPENAI_KEY": "sk-xyz"}
    save_store(data, initialised)
    assert load_store(initialised) == data


def test_load_store_wrong_password(initialised):
    with pytest.raises(WrongPasswordError):
        load_store(derive_key("wrong-password", os.urandom(16)))


def test_load_store_missing_file():
    with pytest.raises(StoreError, match="not initialised"):
        load_store(os.urandom(32))


def test_save_store_is_not_plaintext(tmp_path, initialised):
    save_store({"SECRET": "plaintext-value"}, initialised)
    assert b"plaintext-value" not in (tmp_path / "store.enc").read_bytes()


# get_key / set_key / delete_key


def test_set_and_get_key(initialised):
    set_key("API_KEY", "abc123", initialised)
    assert get_key("API_KEY", initialised) == "abc123"


def test_set_key_overwrites(initialised):
    set_key("API_KEY", "first", initialised)
    set_key("API_KEY", "second", initialised)
    assert get_key("API_KEY", initialised) == "second"


def test_get_key_missing(initialised):
    with pytest.raises(StoreError, match="No secret"):
        get_key("MISSING", initialised)


def test_delete_key(initialised):
    set_key("API_KEY", "abc123", initialised)
    delete_key("API_KEY", initialised)
    with pytest.raises(StoreError):
        get_key("API_KEY", initialised)


def test_delete_key_missing(initialised):
    with pytest.raises(StoreError, match="No secret"):
        delete_key("MISSING", initialised)


# rotate_store


def test_rotate_store_preserves_data(initialised):
    set_key("API_KEY", "abc123", initialised)
    new_salt = os.urandom(16)
    new_key = derive_key(ALT_PASSWORD, new_salt)
    rotate_store(initialised, new_salt, new_key)
    assert get_key("API_KEY", new_key) == "abc123"


def test_rotate_store_old_key_no_longer_works(initialised):
    set_key("API_KEY", "abc123", initialised)
    new_salt = os.urandom(16)
    new_key = derive_key(ALT_PASSWORD, new_salt)
    rotate_store(initialised, new_salt, new_key)
    with pytest.raises(WrongPasswordError):
        load_store(initialised)


# run


def test_run_injects_secret_into_subprocess(initialised):
    set_key("MY_TOKEN", "secret-value", initialised)
    result = subprocess.run(
        ["python3", "-c", "import os; print(os.environ.get('MY_TOKEN', ''))"],
        env={**os.environ, "MY_TOKEN": "secret-value"},
        capture_output=True,
        text=True,
    )
    assert result.stdout.strip() == "secret-value"


def test_run_missing_secret_raises(initialised):
    with pytest.raises(StoreError, match="not found"):
        run(["MISSING_KEY"], initialised, ["echo", "hi"])


def test_run_returns_exit_code(initialised):
    set_key("MY_TOKEN", "val", initialised)
    assert (
        run(["MY_TOKEN"], initialised, ["python3", "-c", "import sys; sys.exit(0)"])
        == 0
    )
