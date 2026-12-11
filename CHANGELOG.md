# Changelog

## 3.1.0 — 2026-12-11

First public release, licensed GPL-3.0-only. Crash-safe output. No change to the
cryptography or the file format.

**Publication**
- Licence: GPL-3.0-only (`LICENSE`, SPDX headers in source files).
- Documentation: `README.md`, `PROTOCOL.md`, `THREAT_MODEL.md`, `SECURITY.md`,
  `TESTING.md`, `BENCHMARKS.md`, `CONTRIBUTING.md`, `THIRD_PARTY_NOTICES.md`,
  `vectors/NOTICE.md` (NIST notice for the bundled ACVP vectors).
- GitHub Actions CI and issue templates.
- Release archives are stored uncompressed so that they reproduce byte-for-byte
  on any machine (deflate output differs between zlib builds; found when CI's
  build of the same commit produced a different hash).

**Fixed (known issues from 3.0.1)**
- Output is written to an unnamed `O_TMPFILE` and named only after every check has
  passed (for decrypt: after the trailer verifies). Killing the process at any
  point before that leaves nothing on disk: no partial file, no unverified
  plaintext, nothing that blocks the next run.
- Output and its directory are fsynced before the command reports success.

**Changed (behaviour)**
- Existing outputs are never replaced unless `--force` is given. Without it, the
  name is created atomically, so a racing writer's file is never overwritten.
- `--force` replaces atomically (hidden name, then rename). If killed in the tiny
  window between those two steps, a hidden `.<output>.<random>.tmp` remains: it is
  the complete, verified output (owner-only); the previous output is untouched.
- Output filesystems without `O_TMPFILE` (e.g. vfat/exFAT, NFS) are refused instead
  of falling back to a named partial file. Write to ext4, btrfs, xfs or tmpfs and copy.
- Requires Linux with `/proc`.

**Documented**
- Storage limits: an unnamed file leaves no directory entry, but its blocks stay on
  the device until overwritten (unreliable on SSDs), and plaintext in memory can be
  swapped. Use full-disk encryption (e.g. LUKS) and encrypted swap for sensitive data.

**Tests**
- `stress_test.py crash`: SIGKILL while writing, after the file fsync, after naming
  but before the directory fsync, and between hidden name and rename (`--force`).
- Racing writers with and without `--force`; atomic no-clobber; failed rename cleanup;
  symlinked outputs; unsupported filesystems. 85 tests in `test_pqhybrid.py`.

## 3.0.1 — 2026-12-11

No change to encryption, decryption or the file format. Tooling only.

- Added `stress_test.py`: chunk-boundary sizes, multi-GiB files (throughput, peak
  memory), many files per process (memory growth), concurrent and racing writers,
  SIGKILL mid-operation, write failures part-way, hostile-file rejection time.
- Added `make_release.py`: reproducible release archives.
- Tests: `MAGIC_LEN` taken from `pqhybrid.MAGIC` instead of a stale literal.

**Known issues (found by stress testing, fix planned for 3.1.0)**
- If the process is killed during decrypt (SIGKILL, OOM, power loss), unverified
  plaintext remains in `<output>.partial` (mode 0600).
- A leftover `.partial` blocks the next run to that output until removed by hand.
- Output files are not fsynced before being renamed into place.

## 3.0.0 — 2026-12-11

First release distributed as an archive. Reads and writes **file format v3 only**.

**Breaking**
- Format v1 and v2 files are no longer read. Decrypt any you still need with the
  build that made them before switching.
- Identities must contain an SLH-DSA key. Identities made before format v3 are not
  accepted; generate a new one. Fingerprints of v3 identities are unchanged.
- Removed: `--allow-v1`, `upgrade`, `PQH_ALLOW_LIBOQS`.

**Format v3**
- Header and trailer signed with ML-DSA-87 + SLH-DSA-SHA2-256s + Ed448; all must verify.
- Signed trailer covers the header and every encrypted chunk; output appears only
  after it verifies (the recipient can no longer attach different contents to a
  sender's header).

**Hardening**
- Strict header validation (exact fields, types and lengths; nesting limit; 1 MiB cap).
- Full key-pair check: every KEM by test encapsulation, ML-DSA by test signature,
  SLH-DSA by its embedded public key, X25519/Ed448 by derivation.
- Owner-only, exclusive, symlink-refusing temporary files; cleanup only of files the
  run created.
- liboqs pinned to 0.17.0; any other version is used only if it passes the
  known-answer self-test (cached per library build).
- Classic McEliece from libmceliece when installed (same wire format), else liboqs.
- `--passphrase-fd N`; `PQH_PASSPHRASE` still works but warns.
- Unexpected exceptions are reported as internal errors with a traceback.
- Python dependencies pinned by SHA-256 (`requirements.lock`), wheels only.

**Verification shipped with this release**
- `test_pqhybrid.py` — 75 functional and adversarial tests.
- `test_kat.py` — liboqs KATs for all KEMs and ML-DSA-87; NIST ACVP vectors for SLH-DSA.
- `test_mceliece_interop.py` — liboqs ⇄ libmceliece cross-check.
- `fuzz_decrypt.py` — raw, malicious-sender header and chunk-stream fuzzing.
