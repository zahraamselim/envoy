"""Tests for the envoy CLI layer (main.py).

Uses Typer's CliRunner for in-process command invocation. Crypto and store
correctness are covered by their own modules.

Note: CliRunner strips the -- separator before it reaches ctx.args (a known
Click/Typer quirk). run's separator parsing is tested via the store layer
directly; CLI wiring is covered by the error path tests below.
"""

import pytest
from typer.testing import CliRunner

import envoy.store as store_module
from envoy.crypto import derive_key
from envoy.main import app
from envoy.store import StoreError, init_store, run, save_store, set_key

runner = CliRunner()
PASSWORD = "test-password"


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "STORE_DIR", tmp_path)
    monkeypatch.setattr(store_module, "SALT_FILE", tmp_path / "salt")
    monkeypatch.setattr(store_module, "STORE_FILE", tmp_path / "store.enc")


@pytest.fixture
def initialised(tmp_path):
    salt = init_store(prompt_fn=lambda _: "y")
    key = derive_key(PASSWORD, salt)
    save_store({}, key)
    return key


@pytest.fixture
def populated(initialised):
    set_key("STRIPE_KEY", "sk_live_abc", initialised)
    set_key("OPENAI_KEY", "sk-xyz", initialised)
    return initialised


# init


def test_init_succeeds(tmp_path):
    result = runner.invoke(app, ["init"], input=f"y\n{PASSWORD}\n{PASSWORD}\n")
    assert result.exit_code == 0
    assert "initialised" in result.output


def test_init_aborts_on_existing_store(initialised):
    result = runner.invoke(app, ["init"], input="n\n")
    assert result.exit_code == 1
    assert "Aborted" in result.output


# set


def test_set_stores_secret(initialised):
    result = runner.invoke(app, ["set", "MY_KEY", "my-value"], input=f"{PASSWORD}\n")
    assert result.exit_code == 0
    assert "Set MY_KEY" in result.output


def test_set_wrong_password(initialised):
    result = runner.invoke(app, ["set", "MY_KEY", "val"], input="wrong\n")
    assert result.exit_code == 1
    assert "Wrong password" in result.output


# get


def test_get_stdout(populated):
    result = runner.invoke(
        app, ["get", "STRIPE_KEY", "--stdout"], input=f"{PASSWORD}\n"
    )
    assert result.exit_code == 0
    assert "sk_live_abc" in result.output


def test_get_missing_key(initialised):
    result = runner.invoke(app, ["get", "MISSING", "--stdout"], input=f"{PASSWORD}\n")
    assert result.exit_code == 1
    assert "MISSING" in result.output


def test_get_wrong_password(populated):
    result = runner.invoke(app, ["get", "STRIPE_KEY", "--stdout"], input="wrong\n")
    assert result.exit_code == 1
    assert "Wrong password" in result.output


# list


def test_list_shows_names(populated):
    result = runner.invoke(app, ["list"], input=f"{PASSWORD}\n")
    assert result.exit_code == 0
    assert "STRIPE_KEY" in result.output
    assert "OPENAI_KEY" in result.output


def test_list_does_not_show_values(populated):
    result = runner.invoke(app, ["list"], input=f"{PASSWORD}\n")
    assert "sk_live_abc" not in result.output
    assert "sk-xyz" not in result.output


def test_list_empty_store(initialised):
    result = runner.invoke(app, ["list"], input=f"{PASSWORD}\n")
    assert result.exit_code == 0
    assert "No secrets" in result.output


def test_list_wrong_password(populated):
    result = runner.invoke(app, ["list"], input="wrong\n")
    assert result.exit_code == 1
    assert "Wrong password" in result.output


# delete


def test_delete_removes_secret(populated):
    result = runner.invoke(app, ["delete", "STRIPE_KEY"], input=f"{PASSWORD}\n")
    assert result.exit_code == 0
    assert "Deleted STRIPE_KEY" in result.output


def test_delete_missing_key(initialised):
    result = runner.invoke(app, ["delete", "MISSING"], input=f"{PASSWORD}\n")
    assert result.exit_code == 1
    assert "MISSING" in result.output


# rotate


def test_rotate_re_encrypts(populated):
    result = runner.invoke(
        app, ["rotate"], input=f"{PASSWORD}\nnew-password\nnew-password\n"
    )
    assert result.exit_code == 0
    assert "re-encrypted" in result.output


def test_rotate_wrong_old_password(populated):
    result = runner.invoke(app, ["rotate"], input="wrong\nnew-pass\nnew-pass\n")
    assert result.exit_code == 1
    assert "Wrong password" in result.output


# run (store-layer tests — CliRunner strips -- before ctx.args)


def test_run_missing_separator(populated):
    result = runner.invoke(app, ["run", "STRIPE_KEY"], input=f"{PASSWORD}\n")
    assert result.exit_code == 1
    assert "--" in result.output


def test_run_missing_secret(initialised):
    with pytest.raises(StoreError, match="not found"):
        run(["MISSING"], initialised, ["echo", "hi"])


def test_run_passes_exit_code(populated):
    code = run(["STRIPE_KEY"], populated, ["python3", "-c", "import sys; sys.exit(0)"])
    assert code == 0
