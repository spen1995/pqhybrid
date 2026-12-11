# Spentek PQHybrid

Defense-in-depth post-quantum file encryption framework featuring mathematically
diverse hybrid key establishment, layered authenticated encryption, triple digital
signatures and bounded-memory streaming.

> **Status: experimental research software.** Not independently audited, not
> certified, not production-ready. Read the [disclaimer](#disclaimer--use-at-your-own-risk)
> and [`THREAT_MODEL.md`](THREAT_MODEL.md) before using it for anything you care about.

## Why

PQHybrid explores how to avoid depending on any single cryptographic primitive or
mathematical assumption, because primitives fail and new cryptanalysis arrives faster
than expected. Every file's key comes from five key-establishment mechanisms
(two lattice-based, two code-based, one elliptic-curve, plus an optional
pre-shared key) and every file is signed with three signature schemes resting on
lattices, SHA-2 hashes and elliptic curves. Each mechanism is combined so that one failing should not break
the whole. Combining algorithms does **not** add their security levels together, and
the composition has not been formally analysed.

## Architecture

| Layer | Algorithms |
|---|---|
| Key establishment | ML-KEM-1024 (module lattice), FrodoKEM-1344-AES (unstructured lattice), HQC-5 (quasi-cyclic codes), Classic McEliece 6688128 (Goppa codes), X25519 (elliptic curve), optional 256-bit pre-shared key |
| Key derivation | HKDF-SHA512 over all shared secrets, bound to a SHA3-512 hash of the full header |
| Encryption | AES-256-GCM-SIV inside XChaCha20-Poly1305, independent keys, 1 MiB authenticated chunks |
| Signatures | ML-DSA-87 + SLH-DSA-SHA2-256s + Ed448 over the header **and** over a trailer covering every chunk; all three must verify |
| Secret keys | Argon2id (256 MiB, t=3, p=2) + XChaCha20-Poly1305, mode 0600 |
| Output | unnamed `O_TMPFILE`, named only after everything verified, fsynced; never overwrites without `--force` |

The exact format is in [`PROTOCOL.md`](PROTOCOL.md).

## Requirements

- **Linux** with `/proc`. Output must go to a filesystem supporting `O_TMPFILE`
  (ext4, btrfs, xfs, tmpfs). vfat/exFAT and NFS are refused.
- Python 3.10+ (developed on 3.13), git, a C compiler, CMake, Ninja.
- liboqs **0.17.0**, built by `build_deps.sh` with Classic McEliece enabled
  (it is off by default from 0.17.0 and liboqs plans to remove it in 0.18.0).
- Optional: **libmceliece**, the official Classic McEliece library, used instead
  of liboqs's copy when installed.

## Installation

```
# Arch Linux
sudo pacman -S --needed base-devel git cmake ninja python
yay -S libmceliece            # optional, from the AUR

# Debian / Ubuntu
sudo apt install build-essential git cmake ninja-build python3-venv
sudo apt install libmceliece-dev   # optional

git clone https://github.com/spen1995/pqhybrid
cd pqhybrid
bash build_deps.sh            # liboqs 0.17.0 -> ~/_oqs, Python deps -> ./.venv
.venv/bin/python test_kat.py  # confirm the library produces the expected outputs
```

`build_deps.sh` checks that the liboqs tag resolves to the expected commit and
installs Python packages only from `requirements.lock`, where every package is pinned
by SHA-256 and installed as a wheel.

Do **not** install the AUR/distribution `liboqs` or `python-liboqs` packages: a
system-wide liboqs is loaded in preference to the pinned build. PQHybrid will then
refuse to run unless that library passes the known-answer self-test.

## Usage

```
# create identities (prompts for a passphrase, 12+ characters)
.venv/bin/python pqhybrid.py keygen --out alice
.venv/bin/python pqhybrid.py keygen --out bob

# optional shared secret, exchanged out of band
.venv/bin/python pqhybrid.py genpsk shared.psk

# alice encrypts for bob
.venv/bin/python pqhybrid.py encrypt report.txt report.pqh \
    --to bob/identity.pub --sign alice/identity.sec --psk shared.psk

# bob decrypts, trusting alice's public key
.venv/bin/python pqhybrid.py decrypt report.pqh report.txt \
    --secret bob/identity.sec --sender alice/identity.pub --psk shared.psk
```

- **Verify fingerprints.** `keygen` prints a fingerprint. Compare it with the other
  person over a separate channel before trusting their `identity.pub`; the fingerprint
  stored in the file only detects corruption.
- `--force` replaces an existing output; without it, existing files are never touched.
- `--passphrase-fd N` reads the passphrase from file descriptor N, for scripts.
  `PQH_PASSPHRASE` also works but is visible to other processes, and prints a warning.
- `--pub` points at your public key when it doesn't sit beside your secret key.
- `--version`, and `--help` on every command.

## File format compatibility

This release reads and writes **format v3 only**, and requires identities that contain
an SLH-DSA key. See [`CHANGELOG.md`](CHANGELOG.md).

## Testing

| Suite | What it covers |
|---|---|
| `test_pqhybrid.py` | 85 functional and adversarial checks: tampering, forgery by the recipient, wrong keys, identity mismatches, output handling, races |
| `test_kat.py` | liboqs known-answer tests for every KEM and ML-DSA-87; NIST ACVP vectors for SLH-DSA |
| `test_mceliece_interop.py` | liboqs ⇄ libmceliece interchangeability |
| `fuzz_decrypt.py` | raw corruption, malicious-sender headers, malicious-sender chunk streams with an exact oracle |
| `stress_test.py` | chunk boundaries, multi-GiB files, memory, concurrency, SIGKILL at each output step, disk-full |

Details, runtimes and known gaps: [`TESTING.md`](TESTING.md). CI runs on every push.

## Performance

Measured during development on a 2-vCPU, 8 GB Linux machine; not independently
reproduced: about **130 MiB/s** each way on a 4 GiB file, and **~300 MiB peak memory**
whatever the file size (dominated by Argon2). Small files cost about 2.6 s to encrypt
(Argon2 plus two SLH-DSA signatures) and 0.6 s to decrypt. See [`BENCHMARKS.md`](BENCHMARKS.md).

## Known limitations

- No forward secrecy: a stolen recipient key and passphrase decrypt every file sent to it.
- The header is not encrypted: it reveals sender and recipient fingerprints and PSK use,
  and the file size reveals the plaintext size.
- No protection against a compromised machine. Python cannot wipe secrets from memory.
- Deleted plaintext can remain on disk (SSDs especially) and in swap; use full-disk
  encryption and encrypted swap.
- Classic McEliece lost much of its security margin to 2026 cryptanalysis; it is kept as
  one of four KEMs, not counted as an independent layer.
- Linux only; no Windows or macOS support.

The full list is in [`THREAT_MODEL.md`](THREAT_MODEL.md).

## Roadmap

Proposed, not promised:

- **3.2:** fewer code paths: drop `PQH_PASSPHRASE` in favour of `--passphrase-fd`, and use
  a single Classic McEliece backend once libmceliece interop is confirmed broadly; pin CI
  actions by commit; repeatable benchmark methodology.
- **Later:** a formal specification and threat model review, analysis of the multi-KEM
  combiner, and independent cryptographic review. No new primitives until then.

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Report vulnerabilities **privately**, as
described in [`SECURITY.md`](SECURITY.md); please don't open public issues for them.

## Licence

GNU General Public License v3.0 only (`GPL-3.0-only`); see [`LICENSE`](LICENSE).
You may use, study, modify and redistribute PQHybrid, including commercially. If you
distribute it or derived works, you must do so under the GPLv3 and provide the
corresponding source. Third-party components and bundled test vectors keep their own
terms; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Disclaimer — Use at Your Own Risk

PQHybrid is experimental cryptographic software provided for research, educational and evaluation purposes.

THE SOFTWARE IS PROVIDED AS IS, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.

To the fullest extent permitted by applicable law, the authors, developers, maintainers and contributors shall not be liable for any claim, damages, data loss, security breach, financial loss or other liability arising from the use, misuse, modification, distribution or inability to use this software.

Users assume responsibility for determining whether this software is suitable for their intended purpose.

PQHybrid has not undergone an independent professional cryptographic audit. It should not be relied upon as the sole means of protecting mission-critical or sensitive information.

No guarantee of absolute security, quantum resistance or fitness for a particular purpose is provided.

Third-party components remain subject to their respective licenses.

This disclaimer supplements the applicable GPLv3 provisions and does not modify or restrict the rights granted by GPLv3.
