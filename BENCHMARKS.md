# Benchmarks

Measured during development on 2026-12-11. **Not independently reproduced.**
Treat them as indicative for similar hardware only.

## Environment

| | |
|---|---|
| Machine | Linux build sandbox (Ubuntu 24.04.5 container), 2 vCPU, 8 GB RAM, ext4 |
| Software | Python 3.13, liboqs 0.17.0, packages from `requirements.lock` |
| Classic McEliece backend | liboqs |

## Results

| Measurement | 3.0.1 | 3.1.0 |
|---|---|---|
| 4 GiB file, encrypt (CLI, end to end) | 32.1 s, 127.6 MiB/s | 31.1 s, 131.6 MiB/s |
| 4 GiB file, decrypt (CLI, end to end) | 32.6 s, 125.7 MiB/s | 32.0 s, 128.1 MiB/s |
| Peak memory, 4 GiB file (enc / dec) | 300 / 300 MiB | 300 / 300 MiB |
| Peak memory, 1 MiB file (enc / dec) | 300 / 300 MiB | 300 / 300 MiB |
| Ciphertext overhead, 4 GiB file | 414,991 bytes (0.0097%) | same |
| Process memory over 60 files (in-process) | 45 MiB, flat | 45 MiB, flat |

3.1.0 adds fsync of the output and its directory. On this machine that made no
measurable difference.

Other figures:

| Operation | Time |
|---|---|
| SLH-DSA-SHA2-256s signature | ~0.7 s (two per encryption) |
| SLH-DSA-SHA2-256s verification | ~1.5 ms |
| Encrypt 2.5 MB file (CLI, incl. Argon2 key unlock) | ~2.6 s |
| Decrypt 2.5 MB file (CLI, incl. Argon2 key unlock) | ~0.6 s |
| Hostile-file rejection (worst case tested) | < 6 ms |
| Fuzzing throughput, fast SLH-DSA variant / production | ~70 / ~2.5 cases per second |

Per-file overhead for small files is about 120 KB: roughly 69 KB of signatures
(header and trailer) and a ~50 KB header dominated by the FrodoKEM and HQC ciphertexts.

## What dominates

- **Memory:** Argon2id's 256 MiB working set when unlocking the secret key. The streaming
  path itself uses a few MiB regardless of file size.
- **Small files:** fixed costs: Argon2 (~0.5 s), the two SLH-DSA signatures (~1.4 s,
  encryption only) and the key-pair check.
- **Large files:** the two AEAD layers plus SHA3-512 over the ciphertext.

## Fuzzing (development, 2026-12-11)

| Campaign | Cases | Findings |
|---|---|---|
| 15 min, fast SLH-DSA variant | 63,547 | 0 |
| 15 min, production SLH-DSA | 2,214 | 0 |
| Earlier runs during development (several versions) | ~200,000 | 1 (deeply nested JSON header from a signed malicious sender caused an uncaught `RecursionError`; fixed before 3.0.0) |

Zero findings does not mean zero bugs.

## Reproducing

```
.venv/bin/python stress_test.py large --gib 4
.venv/bin/python stress_test.py many
.venv/bin/python fuzz_decrypt.py --seconds 900 --seed 101
```
