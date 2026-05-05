# Argon2id parameter benchmark — target hardware: Arch Linux, May 2026.
# Selected: 256 MiB, 1 iteration (~179ms). See docs/architecture.md §3.

import os
import time

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

CONFIGS = [
    (9, 4, "OWASP constrained"),
    (19, 2, "OWASP lower memory"),
    (46, 1, "OWASP minimum"),
    (64, 1, "64 MiB / t=1"),
    (64, 2, "64 MiB / t=2"),
    (128, 1, "128 MiB / t=1"),
    (256, 1, "256 MiB / t=1  [selected]"),
    (512, 1, "512 MiB / t=1"),
]

password = b"test-password"
salt = os.urandom(16)

print(f"{'Config':<30} {'memory':>8} {'iters':>6} {'time (ms)':>10}")
print("-" * 58)

for memory_mib, iters, label in CONFIGS:
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=iters,
        lanes=1,
        memory_cost=memory_mib * 1024,
    )
    start = time.perf_counter()
    kdf.derive(password)
    elapsed = (time.perf_counter() - start) * 1000
    print(f"{label:<30} {memory_mib:>6}MiB {iters:>6} {elapsed:>9.1f}ms")
