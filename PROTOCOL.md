# PQHybrid protocol — file format v3

This describes what `pqhybrid.py` 3.1.0 actually does. If this document and the
code disagree, the code is authoritative and this document has a bug. Security
properties are stated as **design objectives**; none has been formally proven or
independently reviewed (see `THREAT_MODEL.md`).

## Notation

- `lp(x)` — 4-byte big-endian unsigned length of `x`, followed by `x`.
- `b64(x)` — standard Base64 with padding (decoding is strict: invalid characters are rejected).
- `||` — concatenation. All hashes and keys are raw bytes unless stated otherwise.

## Primitives

| Role | Algorithm | Implementation |
|---|---|---|
| KEM (module lattice) | ML-KEM-1024 | liboqs 0.17.0 |
| KEM (unstructured lattice) | FrodoKEM-1344-AES | liboqs 0.17.0 |
| KEM (code-based, quasi-cyclic) | HQC-5 | liboqs 0.17.0 (HQC v5.1.0) |
| KEM (code-based, Goppa) | Classic McEliece 6688128 | libmceliece if installed, else liboqs 0.17.0 |
| Key agreement (classical) | X25519 | `cryptography` |
| Optional pre-shared key | 32 random bytes | — |
| KDF | HKDF-SHA512 | `cryptography` |
| Header / content hashing | SHA3-512 | Python `hashlib` |
| Inner AEAD | AES-256-GCM-SIV | `cryptography` |
| Outer AEAD | XChaCha20-Poly1305 (IETF) | PyNaCl (libsodium) |
| Signature (lattice) | ML-DSA-87, pure, empty context | liboqs 0.17.0 |
| Signature (hash-based, SHA-2) | SLH-DSA-SHA2-256s, pure, empty context | liboqs 0.17.0 |
| Signature (elliptic curve) | Ed448 (pure) | `cryptography` |
| Secret-key protection | Argon2id + XChaCha20-Poly1305 | argon2-cffi, PyNaCl |
| Identity fingerprint | SHA3-256 | Python `hashlib` |

Sizes in bytes (liboqs 0.17.0):

| Algorithm | Public key | Secret key | Ciphertext / signature |
|---|---|---|---|
| ML-KEM-1024 | 1,568 | 3,168 | 1,568 |
| FrodoKEM-1344-AES | 21,520 | 43,088 | 21,696 |
| HQC-5 | 7,237 | 32 | 14,421 |
| Classic McEliece 6688128 | 1,044,992 | 13,932 | 208 |
| ML-DSA-87 | 2,592 | 4,896 | 4,627 |
| SLH-DSA-SHA2-256s | 64 | 128 | 29,792 |
| Ed448 | 57 | 57 | 114 |

All four KEMs produce 32-byte shared secrets.

## Identity

An identity is two files.

**`identity.pub`** — JSON object:

```
{
  "kem":   {"ML-KEM-1024": b64, "FrodoKEM-1344-AES": b64, "HQC-5": b64, "Classic-McEliece-6688128": b64},
  "x25519": b64, "mldsa": b64, "ed448": b64, "slhdsa": b64,
  "fingerprint": hex
}
```

`fingerprint` = SHA3-256 over, in this order:
1. for each KEM name in sorted order: `name || 0x00 || public_key`;
2. for each of `x25519`, `mldsa`, `ed448`, `slhdsa`: `field_name || 0x00 || public_key`.

The fingerprint stored in the file is recomputed on load. **It only detects
corruption:** anyone who replaces the file can recompute it. Public keys must be
authenticated by comparing fingerprints with their owner over a separate channel.

**`identity.sec`** — `"PQHSEC1\n" || salt(16) || nonce(24) || XChaCha20-Poly1305(key, nonce, plaintext, aad="PQHSEC1\n")`
where `key = Argon2id(passphrase, salt, t=3, m=262144 KiB (256 MiB), p=2, length=32)`
and `plaintext` is a JSON object with the same fields as the public file
(`kem` dict, `x25519`, `mldsa`, `ed448`, `slhdsa`) holding secret keys. The file
is created with mode 0600 and must not already exist. Passphrases shorter than
12 characters are refused.

**Key-pair check.** Before an identity is used, the public file is checked
against the secret key: X25519 and Ed448 by deriving the public key; each KEM by
encapsulating to the public key and decapsulating with the secret key; ML-DSA-87
by signing and verifying a fixed message; SLH-DSA by comparing the public key
with the copy embedded in the secret key (FIPS 205 layout
`SK.seed || SK.prf || PK.seed || PK.root`).

## Encrypted file

```
MAGIC                    "PQHYB3\n" (7 bytes)
lp(header)               canonical JSON, see below (at most 1 MiB)
lp(sig_mldsa)            4,627 bytes   \
lp(sig_slhdsa)           29,792 bytes   } each over header_hash
lp(sig_ed448)            114 bytes     /
lp(chunk_0) ... lp(chunk_n)            one or more chunk records
lp("")                   empty record: end of chunks
lp(tsig_mldsa)           \
lp(tsig_slhdsa)           } each over trailer_digest
lp(tsig_ed448)           /
(end of file — any further byte is an error)
```

### Header

JSON object with exactly these keys, serialized with sorted keys and separators
`","` / `":"` (no whitespace):

| Key | Value |
|---|---|
| `v` | integer `3` |
| `kem_ct` | object: KEM name → b64(ciphertext), exactly the four KEMs |
| `x25519_eph` | b64 of the sender's ephemeral X25519 public key (32 bytes) |
| `recipient` | recipient fingerprint (64 lowercase hex) |
| `sender` | sender fingerprint (64 lowercase hex) |
| `psk` | boolean: whether a pre-shared key was mixed in |
| `salt` | b64 of 32 random bytes (HKDF salt) |
| `chunk` | integer `1048576` |
| `cascade` | `["AES-256-GCM-SIV", "XChaCha20-Poly1305"]` |

`header_hash = SHA3-512(MAGIC || header)`.

### Key establishment and derivation

For the recipient's public keys, the sender computes in this fixed order:
`ss_1..ss_4` = encapsulation to ML-KEM-1024, FrodoKEM-1344-AES, HQC-5, Classic
McEliece 6688128; `ss_5` = X25519(fresh ephemeral secret, recipient X25519 key).

```
IKM   = lp(ss_1) || lp(ss_2) || lp(ss_3) || lp(ss_4) || lp(ss_5) || lp(psk or "")
OKM   = HKDF-SHA512(IKM, salt = header.salt, info = "pqhybrid-v3 keys" || header_hash, L = 64)
key_a = OKM[0:32]    (AES-256-GCM-SIV)
key_b = OKM[32:64]   (XChaCha20-Poly1305)
```

Binding `header_hash` into the KDF ties the keys to every KEM ciphertext, the
ephemeral key, both fingerprints, the PSK flag and the salt.

### Chunks

The plaintext is split into 1 MiB pieces; the last may be shorter. An empty
file is one chunk with empty plaintext. For chunk `i`:

```
aad    = header_hash || uint64_be(i) || uint8(final ? 1 : 0)
inner  = n_in(12 random) || AES-256-GCM-SIV(key_a, n_in, plaintext_i, aad)
record = n_out(24 random) || XChaCha20-Poly1305(key_b, n_out, inner, aad)
```

Each record is 68 bytes longer than its plaintext; the reader rejects records
longer than 1 MiB + 68. The index and final flag in the AAD reject reordering,
duplication, truncation and extension.

### Trailer

```
content_hash   = SHA3-512(lp(record_0) || ... || lp(record_n))
trailer_digest = SHA3-512("pqhybrid-v3 trailer" || 0x00 || header_hash || content_hash)
```

The three trailer signatures are over `trailer_digest`, with the sender's keys.
Their purpose: the recipient can derive `key_a`/`key_b`, so without the trailer
a recipient could attach different contents to a header the sender genuinely
signed.

## Decryption procedure

1. Read and check `MAGIC` (older `PQHYB` versions get a specific error).
2. Read the header (≤ 1 MiB) and the three signatures (exact lengths).
3. **Verify all three header signatures** against the trusted sender public key
   supplied on the command line, before any secret key is used.
4. Parse the header strictly: exactly the listed keys and types, nesting limit,
   no non-standard JSON constants, exact Base64 lengths for every ciphertext and
   key, `v = 3`, `chunk = 1048576`, the fixed cascade.
5. Check `recipient` equals the decrypting identity's fingerprint, `sender`
   equals the supplied sender key's fingerprint, and the PSK flag matches whether
   a PSK was supplied.
6. Decapsulate all four KEMs, compute X25519 (a low-order point is rejected), derive keys.
7. Read chunk records one at a time; each one's `final` flag is set exactly when
   the next record is the empty end marker. Decrypt both layers; write the
   plaintext to an unnamed `O_TMPFILE`.
8. Read the three trailer signatures; require end of file; verify all three
   against `trailer_digest`.
9. Only then fsync the file, give it its name (atomic `link`, or hidden name +
   `rename` with `--force`) and fsync the directory.

Any failure ends the operation with an error and leaves no output.

## Compatibility

- Only format v3 is read or written. v1/v2 files are refused.
- Identities without an SLH-DSA key are refused.
- liboqs 0.17.0 is pinned. Another liboqs version is used only if its outputs
  match the pinned known-answer values (`pqkat.self_test`), because algorithm
  output has changed between liboqs releases (HQC changed in 0.17.0).
- Classic McEliece keys and ciphertexts are interchangeable between libmceliece
  and liboqs (`test_mceliece_interop.py`).
- Output requires Linux with `/proc` and an output filesystem supporting `O_TMPFILE`.

## Assumptions behind the design objectives

- **Confidentiality** holds if at least one of the four KEMs, X25519, or the PSK
  is secure and secret, *and* HKDF-SHA512 behaves as a secure combiner here. This
  combiner has not been formally analysed.
- **Content confidentiality and integrity** hold if at least one of the two
  AEAD layers is secure under its independent key.
- **Sender authenticity** holds if at least one of ML-DSA-87, SLH-DSA-SHA2-256s
  and Ed448 is unforgeable, SHA3-512 is collision resistant, and the verifier
  has an authentic copy of the sender's public key.
- There is **no forward secrecy** for the recipient: recipient keys are
  long-lived, and anyone who obtains a recipient's secret key and passphrase can
  decrypt every file ever sent to it.
