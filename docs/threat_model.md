# envoy — Threat Model and Security Guarantees

_Version 1.1 — May 2026_

---

## 1. Overview

envoy is a local-first CLI tool for managing API keys. Secrets are stored encrypted at rest in `~/.envoy/store.enc`, protected by a master password.

Design goal: **a passive attacker who obtains a complete copy of `~/.envoy/` at a single point in time should learn nothing about the stored secrets without the master password, and should be unable to tamper with the store undetected.**

---

## 2. System Components

Two files constitute the entire attack surface at rest:

| File                 | Contents                                              | Confidential?                         |
| -------------------- | ----------------------------------------------------- | ------------------------------------- |
| `~/.envoy/salt`      | 16 bytes of random salt for Argon2id                  | No — public by design                 |
| `~/.envoy/store.enc` | `nonce \|\| ciphertext \|\| Poly1305 tag` (raw bytes) | Yes — encrypted under master password |

The salt is intentionally public — it prevents rainbow table precomputation without needing to be secret. The `store.enc` file contains no metadata; the only information visible without the master password is ciphertext length.

---

## 3. Key Derivation

The encryption key is never stored. It is derived fresh on every invocation:

```
master_password + salt  →  Argon2id  →  32 bytes  →  ChaCha20-Poly1305(key)
```

Argon2id parameters (calibrated on target hardware, May 2026):

| Parameter                | Value                   | Purpose                                                    |
| ------------------------ | ----------------------- | ---------------------------------------------------------- |
| `memory_cost`            | 256 MiB                 | Primary GPU resistance — each guess requires this much RAM |
| `time_cost` (iterations) | 1                       | Sequential passes over the memory matrix                   |
| `parallelism` (lanes)    | 1                       | Independent computation lanes                              |
| `hash_len`               | 32 bytes                | Output fed directly as the ChaCha20-Poly1305 key           |
| `salt`                   | 16 bytes (`os.urandom`) | Unique per `init`, stored in `~/.envoy/salt`               |

At 256 MiB / 1 iteration, derivation takes ~179 ms — imperceptible for interactive use and well above the OWASP minimum (46 MiB / 1 iteration). A 10 GB VRAM GPU fits ~39 parallel Argon2id instances at 256 MiB versus ~78 at 128 MiB, which is why the 128 MiB configuration was rejected despite its lower latency.

The 32-byte output is passed directly to ChaCha20-Poly1305 with no intermediate transformation. For the full benchmark table and parameter rationale, see `scripts/bench_argon2.py` and `docs/architecture.md §3`.

---

## 4. Encryption Scheme

envoy uses ChaCha20-Poly1305 (RFC 8439), an AEAD construction used as a TLS 1.3 ciphersuite. On every write:

1. Generate a fresh 96-bit nonce from `os.urandom(12)`.
2. Encrypt and authenticate: `(ciphertext, tag) = ChaCha20-Poly1305(key, nonce, plaintext)`.
3. Write `nonce || ciphertext || tag` as raw bytes to `store.enc`.

On decryption, the Poly1305 tag is verified before any plaintext is returned. Encryption and authentication are a single inseparable operation — there is no MAC composition for the caller to get wrong, no padding, and no metadata. For the rationale behind choosing ChaCha20-Poly1305 over alternatives, see `docs/architecture.md §2`.

---

## 5. Threat Model

### 5.1 Assets

| Asset                        | Sensitivity | Location                            |
| ---------------------------- | ----------- | ----------------------------------- |
| Plaintext secrets (API keys) | Critical    | Memory only, during decryption      |
| Derived encryption key       | Critical    | Memory only, derived per invocation |
| Master password              | Critical    | Memory only, during password prompt |
| `store.enc`                  | High        | `~/.envoy/store.enc` (disk)         |
| `salt`                       | Low         | `~/.envoy/salt` (disk, not secret)  |

### 5.2 Threat Actors

- Attacker with **read-only access** to `~/.envoy/` (stolen laptop, compromised backup, filesystem snapshot)
- Attacker who can **observe process memory** (memory scraper, cold boot attack)
- Attacker who can **read swap space**
- Attacker attempting **offline dictionary or brute-force** against the master password

### 5.3 Attack Vectors

| Attack                         | Vector                                                           | Mitigation                                                                                                |
| ------------------------------ | ---------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Offline password brute force   | Attacker has `store.enc` and `salt`, guesses passwords           | Argon2id with 256 MiB memory cost — each guess requires significant RAM, limiting GPU parallelism         |
| Rainbow table / precomputation | Precomputed password-to-key mappings                             | Unique salt per `init` prevents precomputation                                                            |
| Ciphertext tampering           | Attacker modifies `store.enc` before decryption                  | Poly1305 tag over full ciphertext — tampered ciphertext fails authentication before plaintext is returned |
| Nonce reuse                    | Repeated nonce under same key breaks ChaCha20-Poly1305           | Fresh 12-byte nonce from `os.urandom` on every encryption — caller never manages nonce                    |
| Key material in memory         | Memory scraper or cold boot recovers key from RAM                | Partial mitigation: short-lived process, key not cached between commands (see §6.2)                       |
| Swap exposure                  | OS pages memory to disk, key material written in plaintext       | Not mitigated by default — requires `mlock(2)` or encrypted swap (see §6.3)                               |
| Weak master password           | Low-entropy password makes brute force feasible despite Argon2id | Argon2id slows guessing but cannot compensate for a trivially guessable password                          |

---

## 6. Security Guarantees

### 6.1 Guarantees Provided

- **Confidentiality at rest.** An attacker with a copy of `~/.envoy/` cannot recover secrets without the master password. At 256 MiB per Argon2id instance, a 10 GB VRAM GPU is limited to ~39 parallel guesses versus millions with PBKDF2.

- **Integrity.** The Poly1305 tag authenticates the full ciphertext. Any modification to `store.enc` is detected before plaintext is returned.

- **IND-CCA2 security.** ChaCha20-Poly1305 rejects unauthenticated ciphertexts before returning any plaintext — chosen-ciphertext attacks are not viable.

- **Salt uniqueness.** Each `envoy init` generates a fresh 16-byte salt. A compromised store from one installation reveals nothing about another.

- **Nonce freshness.** A fresh 96-bit nonce is generated per encryption. The caller never manages the nonce directly — reuse is not possible through normal API usage.

- **No metadata leakage.** `store.enc` contains no version bytes or timestamps. The only information visible without the key is ciphertext length.

### 6.2 Key Material in Memory

The derived key exists in memory from Argon2id's return until process exit. Python's garbage collector makes explicit zeroing unreliable — `bytes` are immutable and the runtime may copy the object freely.

**Applied mitigations:** envoy is a short-lived process — the key is derived, used once, and the process exits. The key is never stored in a module-level variable, written to disk, or logged.

**Deferred:** `bytearray` + `ctypes.memset` for explicit zeroing (unreliable in CPython but reduces exposure on some runtimes); `mlock(2)` to prevent swapping.

### 6.3 Swap Exposure

If the OS pages process memory to disk, key material may be written in plaintext alongside `store.enc`. Mitigations:

- **Encrypted swap partition** (system-level, recommended).
- **`mlock(2)`** — pins pages to RAM, preventing swap. Requires elevated `RLIMIT_MEMLOCK`. Not currently implemented.

---

## 7. Explicit Non-Goals

| Threat                                                    | Reason Out of Scope                                                                                        |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Attacker with persistent filesystem write access          | Can replace `store.enc` or `salt` entirely — equivalent to owning the machine                              |
| Attacker with live process access (`ptrace`, `/proc/mem`) | Can read key material from memory during execution — requires OS-level isolation                           |
| Forward secrecy                                           | If the master password is leaked, all past `store.enc` snapshots are compromised                           |
| Multi-user or network threat model                        | envoy is local-first and single-user                                                                       |
| Side-channel attacks (timing, cache)                      | ChaCha20-Poly1305 has no AES-NI timing dependency; Argon2id exposes no constant-time API in `cryptography` |
| Master password strength enforcement                      | envoy does not enforce password complexity — a weak password cannot be compensated by the KDF              |

---

_envoy Threat Model v1.1 — Key references: Biryukov & Khovratovich (2015), AlFardan & Paterson (2013), Halderman et al. (2008), RFC 9106 (Argon2), RFC 8439 (ChaCha20-Poly1305)._
