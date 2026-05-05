# envoy — Architecture and Design Decisions

_Version 1.0 — May 2026_

---

## 1. Overview

Design decisions behind envoy. The threat model (`docs/threat_model.md`) covers what envoy protects against; this document covers how and why.

---

## 2. Encryption Primitive: ChaCha20-Poly1305

### Why not AES-CBC-based schemes

AES-CBC with a separate HMAC introduces avoidable complexity: PKCS#7 padding (the source of padding oracle attacks), manual MAC composition (three compositions with different security properties — getting this wrong is a well-documented vulnerability class), base64 encoding overhead, and embedded metadata that leaks write patterns. ChaCha20-Poly1305 is a single AEAD primitive — encryption and authentication are inseparable by construction, there is no padding, and `store.enc` contains no metadata beyond ciphertext length.

### Why not AES-GCM

AES-GCM requires AES-NI for both performance and security — without hardware acceleration, GHASH is vulnerable to cache-timing attacks that can leak the authentication key (AlFardan & Paterson, 2013). envoy does not control what hardware it runs on. ChaCha20-Poly1305 performs consistently in software with no hardware dependency.

### Why not XChaCha20-Poly1305

The 192-bit nonce provides safety margin for applications encrypting billions of messages under the same key. envoy encrypts one file occasionally on a single machine — the birthday bound on a 96-bit nonce (~2⁴⁸ encryptions) is never approached. XChaCha20-Poly1305 is also unavailable in the `cryptography` library, requiring a PyNaCl dependency for no practical benefit.

---

## 3. Key Derivation: Argon2id

### Why not PBKDF2 or bcrypt

PBKDF2 is CPU-bound — a modern GPU can run billions of PBKDF2-SHA256 guesses per second in parallel. bcrypt is memory-bound at a fixed 4 KiB, which modern GPU memory bandwidth renders inadequate.

Argon2id is memory-hard: each guess requires a working buffer proportional to `memory_cost`. The memory-time tradeoff bound (Biryukov & Khovratovich, 2015) proves that reducing memory by factor φ requires increasing compute time by at least φ² — the tradeoff cannot be arbitraged away. At 256 MiB per instance, a 10 GB VRAM GPU is limited to ~39 parallel guesses. Argon2id's hybrid access pattern (data-independent first pass, data-dependent thereafter) also provides side-channel resistance absent from Argon2d. It is the OWASP-recommended default KDF.

### Parameter selection

Target: 100–500 ms per derivation for interactive CLI use. Benchmarked on target hardware (Arch Linux, May 2026):

| `memory_cost` | `time_cost` | Time (ms) | Notes                                                         |
| ------------- | ----------- | --------- | ------------------------------------------------------------- |
| 9 MiB         | 4           | 19.5      | OWASP constrained minimum                                     |
| 19 MiB        | 2           | 22.7      | OWASP lower memory                                            |
| 46 MiB        | 1           | 33.6      | OWASP recommended minimum                                     |
| 64 MiB        | 1           | 46.1      | —                                                             |
| 64 MiB        | 2           | 80.5      | —                                                             |
| 128 MiB       | 1           | 90.0      | Rejected — half the GPU resistance of selected, ~89ms cheaper |
| **256 MiB**   | **1**       | **178.7** | **Selected — envoy default**                                  |
| 512 MiB       | 1           | 352.7     | Rejected — latency too high for interactive use               |

See `scripts/bench_argon2.py` for the full benchmark. Parameters should be re-evaluated as hardware improves; `envoy rotate` re-derives under current parameters and re-encrypts the store.

---

## 4. Store Design

### Single store vs. per-secret encryption

The entire JSON store is serialised and encrypted as one ciphertext. The alternative — envelope encryption, with a derived subkey per secret — enables independent rotation and limits blast radius per compromised subkey, but adds a key hierarchy and per-secret salt management. For a personal key manager with tens of entries, the tradeoffs don't justify the complexity in v1. Access patterns are also hidden: an attacker cannot determine how many secrets exist or which were accessed. Deferred to a later version.

### Atomic writes

`save_store` writes to `store.enc.tmp` then renames. `rename(2)` is atomic on Linux — an interrupted write cannot leave a half-written or empty store.

### Error layering

`store.py` catches `cryptography.exceptions.InvalidTag` and re-raises it as `WrongPasswordError`, keeping the CLI free of cryptography library internals. Both a wrong password and a corrupted store raise the same error — the user's recovery path is identical either way.

---

## 5. CLI Design

### Subprocess injection over .env

Writing secrets to `.env` means plaintext on disk, defeating the store. `envoy run` injects secrets only into the child process's environment — they never touch disk or the parent shell. One known exposure: `/proc/<pid>/environ` is owner-readable on Linux for the process lifetime. This is an OS-level constraint outside Python's reach without `mlock` (non-goal, see `docs/threat_model.md §7`).

### envoy get: clipboard default

`get` copies to clipboard by default. Stdout lands in the terminal scrollback buffer and shell history; clipboard access requires process-level privileges most background processes don't have. `--stdout` is available for scripting and headless environments where clipboard is unavailable.

### envoy run: -- separator

`run` uses `--` to separate secret names from the subprocess command:

```
envoy run STRIPE_KEY OPENAI_KEY -- python app.py --port 8080
```

Without it, `--port` is ambiguous — does it belong to envoy or to the subprocess? `--` follows the same convention as `docker run`, `kubectl exec`, and `ssh`. Shell builtins and aliases require explicit shell invocation (`bash -c "..."`) since `subprocess.run` does not go through the shell.

---

_envoy Architecture v1.0 — Key references: Biryukov & Khovratovich (2015), AlFardan & Paterson (2013), Vaudenay (2002), RFC 9106 (Argon2), RFC 8439 (ChaCha20-Poly1305)._
