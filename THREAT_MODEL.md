# Threat model

PQHybrid is experimental. Everything below is an **intended** property of the
design, stated so it can be checked and challenged. None of it has been formally
proven or independently reviewed. See `PROTOCOL.md` for the exact construction.

## What it protects

Files at rest or in transit between people who have exchanged and verified each
other's public identities. One sender, one recipient per file, an optional
pre-shared key.

## Intended properties

| Property | Intended against | Relies on |
|---|---|---|
| **Confidentiality** of file contents | Anyone without the recipient's secret key file **and** passphrase (and the PSK, if one was used), including an adversary who stores ciphertext now and attacks it later with a quantum computer | At least one of ML-KEM-1024, FrodoKEM-1344-AES, HQC-5, Classic McEliece 6688128, X25519 or the PSK remaining secure; HKDF-SHA512 as combiner; at least one of the two AEAD layers |
| **Sender authentication** | Anyone, including the recipient, trying to produce a file that verifies as coming from a sender | At least one of ML-DSA-87, SLH-DSA-SHA2-256s, Ed448 remaining unforgeable; SHA3-512 collision resistance; an **authentic** sender public key |
| **Integrity** of contents | Modification, truncation, extension, reordering, splicing between files | AEAD tags with chunk index and final flag; signed trailer over every chunk |
| **Algorithm diversity** | A break of one mathematical family | Module lattices, unstructured lattices, quasi-cyclic codes, Goppa codes and elliptic curves for key establishment; lattices, SHA-2 hash-based and elliptic curves for signatures |
| **Robust parsing** | Hostile files from strangers *and* from trusted senders | Signatures checked before any secret is used; strict, size-bounded header parsing; fuzzed |
| **Crash safety** | Process killed or failing mid-operation | Output has no name until fully verified; fsync of file and directory |
| **Private-key protection** | Theft of the `identity.sec` file alone | Argon2id (256 MiB, t=3, p=2) and passphrase strength (12-character minimum) |

Combining algorithms is meant to avoid depending on any single one. It does
**not** add their security levels together.

## Explicitly not protected

- **Compromised endpoints.** Malware, a malicious root user, or anyone who can read
  your memory, keystrokes or decrypted files defeats all of this.
- **Stolen secret key plus passphrase.** Whoever has both can decrypt every file
  ever sent to that identity. There is **no forward secrecy**.
- **Unverified public keys.** The fingerprint inside `identity.pub` is a
  checksum, not a signature. If an attacker swaps someone's public file and you
  don't compare fingerprints out of band, you will encrypt to the attacker or
  accept their files as genuine.
- **Malicious or broken dependencies.** liboqs, libsodium, OpenSSL (via
  `cryptography`), argon2 and Python itself are trusted. Python packages are
  pinned by hash and liboqs to a commit, which helps against substitution but not
  against an upstream flaw.
- **Metadata.** The header is not encrypted. It reveals the sender's and
  recipient's fingerprints and whether a PSK was used. Header and per-chunk
  overhead are fixed, so the ciphertext size reveals the exact plaintext size.
  Pad files yourself before encrypting if their size is sensitive.
- **Deniability.** Files are signed; the recipient can show a third party that
  the sender signed them.
- **Replay and freshness.** There are no timestamps or sequence numbers. An old
  file can be re-sent and will verify again.
- **Forensic erasure.** Unverified plaintext never gets a file name, but data
  blocks remain on the storage device until overwritten (unreliable on SSDs), and
  plaintext in memory can be swapped out. Use full-disk encryption (e.g. LUKS)
  and encrypted swap.
- **Memory hygiene.** Python cannot reliably wipe secrets from memory.
- **Side channels.** Constant-time behaviour depends entirely on the underlying
  libraries. The Python layer has not been analysed for timing leaks.
- **Future cryptanalysis in general.** Diversity hedges against a break in one
  family. It is not a guarantee against every development.

## Notes on specific components

- **Classic McEliece.** Published 2026 cryptanalysis estimates key recovery well
  below the parameter set's original claims, though still far from practical.
  Germany's BSI now advises against it for new systems. PQHybrid keeps it as one
  of four KEMs; because all shared secrets are combined, a weakened KEM does not
  reduce confidentiality while another holds. It should not be counted as an
  independent security layer.
- **Combiner.** HKDF over length-prefixed shared secrets, bound to a hash of the
  full header (including every KEM ciphertext). This is a common pattern, but its
  security for this specific multi-KEM composition has not been formally analysed.
- **Signature order.** Verification stops at the first failure. That reveals which
  signature failed, which is not secret.

## Resource limits

Headers are capped at 1 MiB and chunk records at 1 MiB + 68 bytes. Signatures must
have exact lengths. Memory use is independent of file size: about 300 MiB peak,
dominated by Argon2. Hostile files are rejected within milliseconds in testing
(`stress_test.py malformed`).

## Assurance status

There is no independent cryptographic audit, no formal proof, and no
certification. The testing done so far is described in `TESTING.md`. Tests can
show the presence of bugs, never their absence.
