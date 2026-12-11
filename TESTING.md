# Testing

Testing is the main way this project earns trust, so every suite is in the
repository and runs locally. Commands assume the dependencies were installed with
`build_deps.sh` and are run with `.venv/bin/python`.

| Suite | Command | Runtime* | Needs |
|---|---|---|---|
| Functional / adversarial | `test_pqhybrid.py` | ~1 min | liboqs 0.17.0 |
| Known-answer tests | `test_kat.py` (quick) / `test_kat.py --all` | seconds / ~10 s | liboqs |
| McEliece interop | `test_mceliece_interop.py` | ~15 s | liboqs **and** libmceliece (skips with exit 2 otherwise) |
| Fuzzing | `fuzz_decrypt.py --seconds N [--seed S] [--real-slh]` | as set | liboqs |
| Stress | `stress_test.py [sections] [--gib G] ...` | minutes | ~3× `--gib` free disk |
| Release reproducibility | `make_release.py`, compare SHA-256 with the published `SHA256SUMS` | seconds | — |

\*On a 2-core machine.

## test_pqhybrid.py — 85 checks

End-to-end through the CLI, plus in-process checks using pqhybrid's own functions:

- **Round trips:** empty, tiny, 2.5 MB, exact multiple of the chunk size; with and without PSK.
- **Tampering:** bit flips in header, middle chunk, last chunk and trailer; truncation
  mid-chunk and at a chunk boundary; last chunk removed with a well-formed ending kept;
  trailer removed; data appended; chunks swapped; header spliced from another file.
- **Recipient forgery:** the recipient derives the file keys, writes new contents that
  pass chunk authentication, and keeps the sender's header and trailer. Must be rejected.
- **Wrong keys:** missing/wrong PSK, wrong passphrase, wrong recipient, wrong sender.
- **Identity checks:** a public file carrying someone else's ML-DSA, HQC, McEliece or
  SLH-DSA key (with a valid recomputed fingerprint) is refused; tampered fingerprints,
  damaged or incomplete key files, a validly signed header naming another sender.
- **Output handling:** existing outputs refused without `--force`; `--force` replaces
  atomically; symlinked outputs never written through; a racing writer's file is not
  overwritten; a failed rename keeps the old output; unsupported filesystems refused;
  no temporary files left anywhere; outputs are mode 0600.
- **Passphrases:** `--passphrase-fd`, unreadable descriptor, missing trailing newline,
  minimum length from every source, warning for `PQH_PASSPHRASE`.
- **Robustness:** older formats refused clearly; unexpected exceptions reported as
  internal errors with a traceback; liboqs self-test accepts matching output, refuses
  differing output, and caches its result.

## test_kat.py — known-answer tests

- ML-KEM-1024, FrodoKEM-1344-AES, HQC-5, Classic McEliece 6688128 and ML-DSA-87:
  liboqs's NIST-format KAT output is rebuilt through the same Python calls pqhybrid
  makes, with the NIST AES-256 CTR_DRBG injected as the random source. Its SHA-256 is
  compared with liboqs 0.17.0's official values (1 vector quick, all 100/10 with `--all`).
- SLH-DSA-SHA2-256s: NIST ACVP (FIPS 205) vectors in `vectors/`: key generation from
  given seeds, deterministic and randomized signing, and verification cases, 12 of
  which must be rejected. 30 cases with `--all`.

Known-answer tests show the primitives produce the expected outputs. They say nothing
about the security of the composition.

## test_mceliece_interop.py

Keys, ciphertexts and decapsulations crossed between liboqs and libmceliece in every
combination, identical implicit-rejection output for corrupted ciphertexts,
wrong-length input refusal, and full CLI round trips with an identity made by one
backend and a file decrypted with the other. Exits 2 (skip) when either library is
unavailable.

## fuzz_decrypt.py

Three attacker models, mixed:

- **raw:** byte-level corruption of real files (framing, length fields, signature parsing);
- **header:** a malicious *sender* who validly re-signs mutated headers (strict parser);
- **stream:** a malicious sender who knows the file keys and builds arbitrary chunk
  sequences. Exact oracle: decrypt must accept precisely the well-formed streams.

Every case must end in the expected plaintext or a clean `PQError`, with no output or
temporary file left and no case slower than 10 s. Findings are saved to `fuzz-findings/`
with a replay command. By default the fuzzer's throwaway identities use the fast
SLH-DSA-SHA2-128f parameter set, because almost every case needs fresh signatures.
The code paths are the same; `--real-slh` uses the production set.

The fuzzer's ability to detect bugs was checked by deleting the trailer signature
check from a copy of the code. It reported accepted forgeries within seconds.

## stress_test.py

| Section | Checks |
|---|---|
| `sizes` | round trips at every chunk boundary ±1 and random sizes up to 5 MiB |
| `large` | one large file through the CLI: byte-exact, throughput, peak memory vs. a 1 MiB file |
| `many` | many files in one process: memory must not grow |
| `parallel` | concurrent encrypt/decrypt; racing writers with and without `--force` |
| `crash` | SIGKILL while writing, after fsync, after naming, and in the `--force` rename window |
| `diskfull` | write failures part-way (file-size limit): clean error, nothing left |
| `malformed` | rejection time and memory for hostile files (4 GiB length fields, 3 GiB of junk, ...) |

Options: `--gib` (1), `--files` (60), `--procs` (4), `--races` (10), `--seed` (1),
`--dir` (scratch location; the large section needs about 3× `--gib`).

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request: syntax check,
locked dependency install, the pinned liboqs build (cached), known-answer tests,
McEliece interop against the distribution's libmceliece, the functional suite, quick
stress sections, a short fuzz run, and a release reproducibility check. The full
stress run and a long fuzz campaign are opt-in (`workflow_dispatch`).

## Coverage

Measured with `coverage` over the functional, KAT, interop, crash/disk-full stress and
fuzz runs: about 95% of `pqhybrid.py` (statements and branches). Not covered:
interactive passphrase prompts, Ctrl-C, and environment failures such as liboqs
missing an algorithm or an unwritable cache directory.

## Known gaps

- Interactive passphrase prompts are tested manually only.
- Real power loss is not simulated. That needs fault-injecting block devices; the
  crash tests use SIGKILL.
- The liboqs self-test was exercised by pretending the loaded version differs, not
  against a genuinely different liboqs build.
- McEliece interop runs in CI against the distribution's libmceliece (Ubuntu
  24.04: `0~20230612`), where it passed 36/36 on the first public CI run. Newer
  libmceliece releases have not been tested yet.
