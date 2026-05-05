"""
envoy CLI — encrypted API key management.

    init                        First-time setup
    set <name> <value>          Store a secret
    get <name>                  Copy to clipboard (--stdout to print)
    list                        List secret names
    delete <name>               Remove a secret
    rotate                      Re-encrypt under a new password
    run <names...> -- <cmd...>  Inject secrets into a subprocess
"""

import os
from typing import Annotated

import typer

from envoy.crypto import derive_key
from envoy.store import (
    StoreError,
    WrongPasswordError,
    delete_key,
    get_key,
    init_store,
    load_store,
    read_salt,
    rotate_store,
    run,
    save_store,
    set_key,
)

app = typer.Typer(help="Encrypted API key management.", no_args_is_help=True)


def _prompt_password(prompt: str = "Master password") -> str:
    return typer.prompt(prompt, hide_input=True)


def _derive(password: str) -> bytes:
    return derive_key(password, read_salt())


def _abort(message: str) -> None:
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(1)


@app.command()
def init() -> None:
    """Initialise the store. Prompts before overwriting an existing one."""
    try:
        salt = init_store(prompt_fn=input)
    except StoreError as e:
        _abort(str(e))
        return

    password = _prompt_password("Choose a master password")
    typer.prompt("Confirm password", hide_input=True, confirmation_prompt=False)

    save_store({}, derive_key(password, salt))
    typer.echo("Store initialised.")


@app.command(name="set")
def set_command(
    name: Annotated[str, typer.Argument(help="Secret name, e.g. STRIPE_KEY")],
    value: Annotated[str, typer.Argument(help="Secret value")],
) -> None:
    """Store a secret under NAME."""
    try:
        set_key(name, value, _derive(_prompt_password()))
    except WrongPasswordError:
        _abort("Wrong password.")
    except StoreError as e:
        _abort(str(e))

    typer.echo(f"Set {name}.")


@app.command()
def get(
    name: Annotated[str, typer.Argument(help="Secret name")],
    stdout: Annotated[
        bool, typer.Option("--stdout", help="Print instead of copying to clipboard.")
    ] = False,
) -> None:
    """Copy NAME to clipboard, or print with --stdout."""
    try:
        value = get_key(name, _derive(_prompt_password()))
    except WrongPasswordError:
        _abort("Wrong password.")
        return
    except StoreError as e:
        _abort(str(e))
        return

    if stdout:
        typer.echo(value)
        return

    try:
        import pyperclip

        pyperclip.copy(value)
        typer.echo(f"Copied {name} to clipboard.")
    except Exception:
        _abort("Clipboard unavailable. Use --stdout to print, or install pyperclip.")


@app.command(name="list")
def list_command() -> None:
    """List stored secret names."""
    try:
        data = load_store(_derive(_prompt_password()))
    except WrongPasswordError:
        _abort("Wrong password.")
        return
    except StoreError as e:
        _abort(str(e))
        return

    if not data:
        typer.echo("No secrets stored.")
        return

    for name in sorted(data):
        typer.echo(name)


@app.command()
def delete(name: Annotated[str, typer.Argument(help="Secret name")]) -> None:
    """Remove NAME from the store."""
    try:
        delete_key(name, _derive(_prompt_password()))
    except WrongPasswordError:
        _abort("Wrong password.")
    except StoreError as e:
        _abort(str(e))

    typer.echo(f"Deleted {name}.")


@app.command()
def rotate() -> None:
    """Re-encrypt the store under a new master password."""
    import envoy.store as store_module

    old_password = _prompt_password("Current master password")
    new_password = _prompt_password("New master password")
    typer.prompt("Confirm new password", hide_input=True, confirmation_prompt=False)

    try:
        new_salt = os.urandom(16)
        rotate_store(
            _derive(old_password), new_salt, derive_key(new_password, new_salt)
        )
        store_module.SALT_FILE.write_bytes(new_salt)
    except WrongPasswordError:
        _abort("Wrong password.")
    except StoreError as e:
        _abort(str(e))

    typer.echo("Store re-encrypted under new password.")


@app.command(
    name="run",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def run_cmd(ctx: typer.Context) -> None:
    """Inject secrets into a subprocess.

    \b
    Usage:
        envoy run STRIPE_KEY OPENAI_KEY -- python app.py
        envoy run AWS_SECRET -- make deploy
        envoy run API_KEY -- npm run dev

    Everything after -- is the command. Secrets are injected via the child
    process environment only — they never touch disk or your shell.
    """
    all_args = ctx.args

    if "--" not in all_args:
        _abort("Missing -- separator. Usage: envoy run SECRET_NAME -- command")
        return

    sep = all_args.index("--")
    secret_names = all_args[:sep]
    cmd = all_args[sep + 1 :]

    if not secret_names:
        _abort("Provide at least one secret name before --.")
        return
    if not cmd:
        _abort("Provide a command after --.")
        return

    try:
        exit_code = run(secret_names, _derive(_prompt_password()), cmd)
    except WrongPasswordError:
        _abort("Wrong password.")
        return
    except StoreError as e:
        _abort(str(e))
        return

    raise typer.Exit(exit_code)


if __name__ == "__main__":
    app()
