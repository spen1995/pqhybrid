# Third-party notices

PQHybrid's own code is licensed under GPL-3.0-only (see `LICENSE`). This file lists
third-party material that the project **bundles** and third-party software it
**uses** at run time or build time. Licences were checked against each package's
metadata or the upstream project on 2026-12-11.

## Bundled

| Item | Location | Source | Terms |
|---|---|---|---|
| SLH-DSA-SHA2-256s ACVP test vectors (extract) | `vectors/slh_dsa_sha2_256s_acvp.json` | NIST ACVP-Server v1.1.0.42 | NIST software notice, reproduced in full in `vectors/NOTICE.md`; modifications described there |
| liboqs known-answer-test SHA-256 values | `pqkat.py` (`EXPECTED`) | liboqs 0.17.0, `tests/KATs/{kem,sig}/kats.json` | liboqs is MIT-licensed; these are digests of test output, reproduced with attribution |

`pqkat.py` reimplements the NIST AES-256 CTR_DRBG and the layout of liboqs's KAT
response text in order to compare against those digests; no liboqs source code is
copied.

## Used, not bundled

None of these are included in this repository or its release archives. They are
installed separately: Python packages from PyPI, pinned by SHA-256 in
`requirements.lock`; liboqs built from source by `build_deps.sh`; libmceliece from
your distribution.

| Software | Version | Licence | Role |
|---|---|---|---|
| liboqs | 0.17.0 (pinned commit) | MIT (some bundled third-party components under other permissive licences; see liboqs's `README.md`) | ML-KEM, FrodoKEM, HQC, Classic McEliece, ML-DSA, SLH-DSA |
| liboqs-python | 0.16.0.2 | MIT | Python bindings for liboqs |
| cryptography | 50.0.1 | Apache-2.0 OR BSD-3-Clause | X25519, Ed448, AES-256-GCM-SIV, HKDF |
| PyNaCl | 1.6.2 | Apache-2.0 | XChaCha20-Poly1305 (libsodium) |
| argon2-cffi | 25.1.0 | MIT | Argon2id |
| argon2-cffi-bindings | 26.2.0 | MIT | Argon2 C bindings (dependency of argon2-cffi) |
| cffi | 2.1.1 | MIT-0 | C FFI (dependency) |
| pycparser | (pinned in `requirements.lock`) | BSD-3-Clause | dependency of cffi |
| libmceliece | distribution package (optional) | Public domain; SPDX `LicenseRef-PD-hp OR CC0-1.0 OR 0BSD OR MIT-0 OR MIT` | Classic McEliece backend, when installed |

All of the above licences are compatible with distributing PQHybrid under
GPL-3.0-only. Each component remains under its own licence.
