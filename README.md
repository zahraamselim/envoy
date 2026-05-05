# envoy

Local-first CLI tool for encrypted API key management.

Secrets are stored in `~/.envoy/store.enc`, encrypted at rest with ChaCha20-Poly1305 under a master password. The key is never stored — it is derived fresh on every invocation using Argon2id.

---

## Install

```bash
git clone https://github.com/zahraamselim/envoy
cd envoy
pip install -e .
```

Requires Python 3.12+.

---

## Usage

### Init

```bash
envoy init
```

Creates `~/.envoy/`, generates a random salt, and writes an empty encrypted store. Prompts before overwriting an existing store.

### Set a secret

```bash
envoy set STRIPE_KEY sk_live_abc123
```

### Get a secret

```bash
envoy get STRIPE_KEY           # copies to clipboard
envoy get STRIPE_KEY --stdout  # prints to stdout
```

### List secrets

```bash
envoy list
```

Prints secret names only — values are never shown.

### Delete a secret

```bash
envoy delete STRIPE_KEY
```

### Rotate the master password

```bash
envoy rotate
```

Prompts for the current password, then the new password. Generates a fresh salt and re-encrypts the store. The old password is invalidated immediately.

### Run a command with injected secrets

```bash
envoy run STRIPE_KEY OPENAI_KEY -- python app.py
envoy run AWS_SECRET -- make deploy
envoy run API_KEY -- npm run dev
```

Named secrets are injected into the subprocess environment only. They never touch disk or the parent shell. The exit code of the subprocess is forwarded.

---

## How it works

```
master_password + salt  →  Argon2id  →  32-byte key  →  ChaCha20-Poly1305
```

**Key derivation.** Argon2id with 256 MiB memory cost and 1 iteration. Memory-hard by design: each password guess requires 256 MiB of RAM, limiting a 10 GB VRAM GPU to ~39 parallel guesses. Parameters were benchmarked on target hardware; see `scripts/bench_argon2.py` and `docs/threat_model.md` for detail.

**Encryption.** ChaCha20-Poly1305 AEAD. A fresh 12-byte nonce is generated per write. The store is written as `nonce || ciphertext || tag` — raw bytes, no metadata. The Poly1305 tag is verified before any plaintext is released; a tampered or forged store is rejected at the authentication step.

**Store format.** The plaintext is a JSON object mapping secret names to values. The entire store is re-encrypted on every write. Two files exist on disk:

| File                 | Contents                         | Secret? |
| -------------------- | -------------------------------- | ------- |
| `~/.envoy/salt`      | 16-byte random salt              | No      |
| `~/.envoy/store.enc` | `nonce \|\| ciphertext \|\| tag` | Yes     |

---

## Threat model

envoy is designed against a passive attacker with a complete copy of `~/.envoy/` at a single point in time. The full threat model, including explicit non-goals, design rationale, and parameter calibration, is in [`docs/threat_model.md`](docs/threat_model.md).

**In scope:** offline dictionary attacks, stolen backups, filesystem snapshots.

**Out of scope:** live process access, forward secrecy, multi-user or network threat models.

---

## Development

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

Tests are isolated — nothing writes to `~/.envoy/` during the test run.

---

## Project structure

```
envoy/
├── envoy/
│   ├── crypto.py   # Argon2id key derivation, ChaCha20-Poly1305 encrypt/decrypt
│   ├── store.py    # Store init, read/write, CRUD, rotation, subprocess injection
│   └── main.py     # Typer CLI
├── tests/
│   ├── test_crypto.py
│   ├── test_store.py
│   └── test_main.py
├── docs/
│   ├── threat_model.md
│   └── architecture.md
└── scripts/
    └── bench_argon2.py
```
