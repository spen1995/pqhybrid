#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""pqhybrid - hybrid post-quantum file encryption (proof of concept).

Key agreement : ML-KEM-1024 + FrodoKEM-1344 + HQC-5 + Classic McEliece 6688128 + X25519 (+ optional 256-bit PSK)
Combiner      : HKDF-SHA512 over every secret, bound to a SHA3-512 hash of the full header
Authenticity  : ML-DSA-87 + SLH-DSA-SHA2-256s + Ed448 signatures (all must verify) over
                (1) the header, checked before any secret key is used, and
                (2) a trailer covering the header and every encrypted chunk
                Lattice, hash-based (SHA-2) and elliptic-curve: forging needs all three broken.
Data          : chunked cascade, AES-256-GCM-SIV inside XChaCha20-Poly1305, independent keys

File format (v3, the only format this release reads or writes):
  MAGIC | lp(header) | lp(sig_mldsa) | lp(sig_slhdsa) | lp(sig_ed448)
        | lp(chunk)... | lp(empty) | lp(tsig_mldsa) | lp(tsig_slhdsa) | lp(tsig_ed448)
  tsig = sign(SHA3-512("pqhybrid-v3 trailer\\0" | header_hash | SHA3-512(every lp(chunk))))
The decrypted file is only moved into place after the trailer verifies, so a
recipient cannot attach different contents to a sender's signed header.

Public-key fingerprints only detect corruption. Trust a public key only after
comparing its fingerprint with its owner over a separate channel.

Output files: written to an unnamed O_TMPFILE and given a name only after every
check passed (decrypt: after the trailer verifies), fsynced with their directory.
A crash or kill before that leaves nothing behind. Existing outputs are never
replaced unless --force is given. Requires Linux and an output filesystem with
O_TMPFILE support (ext4, btrfs, xfs, tmpfs); others are refused.

Storage limits: an unnamed file leaves no directory entry, but its data blocks
remain on the device until overwritten, and SSD wear-levelling makes overwriting
unreliable; plaintext in memory can also be swapped out. For sensitive data, run
on full-disk encryption (e.g. LUKS) with encrypted swap.

PROOF OF CONCEPT. Not audited. Python cannot reliably wipe secrets from memory.
Do not make this the only copy of anything you care about.
"""
import argparse
import base64
import ctypes
import ctypes.util
import errno
import functools
import getpass
import hashlib
import json
import os
import secrets
import struct
import sys
import warnings

with warnings.catch_warnings():
    # liboqs-python 0.16 warns about liboqs 0.17; the exact version is checked in check_algs()
    warnings.simplefilter("ignore")
    import oqs
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey, Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)

__version__ = "3.1.0"
MAGIC = b"PQHYB3\n"
SIG_SLH = "SLH_DSA_PURE_SHA2_256S"
SIG_KINDS = ("mldsa", "slhdsa", "ed448")  # signatures on header and trailer, in file order
SIG_NAMES = {"mldsa": "ML-DSA-87", "slhdsa": "SLH-DSA-SHA2-256s", "ed448": "Ed448"}

SEC_MAGIC = b"PQHSEC1\n"
CHUNK = 1 << 20  # 1 MiB plaintext per chunk
KEM_WANTED = ["ML-KEM-1024", "FrodoKEM-1344-AES", "HQC-5", "Classic-McEliece-6688128"]
SIG_PQ = "ML-DSA-87"
OQS_SIGS = {"mldsa": SIG_PQ, "slhdsa": SIG_SLH}
ARGON = dict(time_cost=3, memory_cost=262144, parallelism=2)  # 256 MiB
# Algorithm output is not stable across liboqs releases (HQC changed in 0.17.0).
# Another version is used only if it passes the known-answer self-test (pqkat.py).
LIBOQS_VERSION = "0.17.0"
PASS_FD = None  # --passphrase-fd
MIN_PASS = 12


class PQError(Exception):
    pass


def b64e(b):
    return base64.b64encode(b).decode()


def b64d(s):
    return base64.b64decode(s.encode(), validate=True)


def raw_pub(k):
    return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_priv(k):
    return k.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )


MCELIECE = "Classic-McEliece-6688128"


class LibMcEliece:
    """Classic McEliece 6688128 from libmceliece, the official implementation.

    Same wire format as liboqs (round-4 spec, identical key and ciphertext sizes),
    so identities made with either backend work with the other. liboqs drops
    Classic McEliece after 0.17.0; this backend removes that dependency.
    """
    PK, SK, CT, SS = 1044992, 13932, 208, 32
    _lib = None

    @classmethod
    def load(cls):
        if cls._lib is None:
            name = ctypes.util.find_library("mceliece")
            if not name:
                raise PQError("libmceliece not found (Arch: install 'libmceliece' from the AUR)")
            lib = ctypes.CDLL(name)
            c = ctypes.c_char_p
            lib.mceliece_kem_6688128_keypair.argtypes, lib.mceliece_kem_6688128_keypair.restype = [c, c], None
            lib.mceliece_kem_6688128_enc.argtypes, lib.mceliece_kem_6688128_enc.restype = [c, c, c], ctypes.c_int
            lib.mceliece_kem_6688128_dec.argtypes, lib.mceliece_kem_6688128_dec.restype = [c, c, c], ctypes.c_int
            cls._lib = lib
        return cls._lib

    def __init__(self, secret_key=None):
        self.lib, self.sk = self.load(), secret_key

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sk = None

    def generate_keypair(self):
        pk, sk = ctypes.create_string_buffer(self.PK), ctypes.create_string_buffer(self.SK)
        self.lib.mceliece_kem_6688128_keypair(pk, sk)
        self.sk = sk.raw
        return pk.raw

    def export_secret_key(self):
        return self.sk

    def encap_secret(self, pk):
        if len(pk) != self.PK:
            raise PQError("Classic McEliece public key has the wrong length")
        ct, ss = ctypes.create_string_buffer(self.CT), ctypes.create_string_buffer(self.SS)
        if self.lib.mceliece_kem_6688128_enc(ct, ss, pk) != 0:
            raise PQError("Classic McEliece encapsulation failed")
        return ct.raw, ss.raw

    def decap_secret(self, ct):
        if len(ct) != self.CT or self.sk is None or len(self.sk) != self.SK:
            raise PQError("Classic McEliece ciphertext or secret key has the wrong length")
        ss = ctypes.create_string_buffer(self.SS)
        if self.lib.mceliece_kem_6688128_dec(ss, ct, self.sk) != 0:
            raise PQError("Classic McEliece decapsulation failed")
        return ss.raw


@functools.lru_cache(maxsize=None)
def mceliece_backend():
    """PQH_MCELIECE=auto (default: libmceliece if installed, else liboqs) | libmceliece | liboqs"""
    choice = os.environ.get("PQH_MCELIECE", "auto")
    if choice not in ("auto", "libmceliece", "liboqs"):
        raise PQError("PQH_MCELIECE must be auto, libmceliece or liboqs")
    if choice != "liboqs":
        try:
            LibMcEliece.load()
            return "libmceliece"
        except (PQError, OSError, AttributeError) as e:
            if choice == "libmceliece":
                raise PQError(f"libmceliece requested but unusable: {e}")
    return "liboqs"


def kem_for(alg, secret_key=None):
    if alg == MCELIECE and mceliece_backend() == "libmceliece":
        return LibMcEliece(secret_key)
    return oqs.KeyEncapsulation(alg, secret_key)


def check_algs():
    kems = set(oqs.get_enabled_kem_mechanisms())
    sigs = set(oqs.get_enabled_sig_mechanisms())
    from_oqs = [a for a in KEM_WANTED if not (a == MCELIECE and mceliece_backend() == "libmceliece")]
    missing = [a for a in from_oqs if a not in kems] + [s for s in OQS_SIGS.values() if s not in sigs]
    if missing:
        raise PQError("liboqs is missing algorithms: " + ", ".join(missing))
    liboqs_self_test(from_oqs)


def liboqs_self_test(kems_from_oqs):
    """A liboqs other than the pinned one is used only if its output is identical.

    Runs the known-answer tests once per library build (result cached by the
    library file's SHA-256), so liboqs security updates work without risking
    files or identities that the next version could not open.
    """
    have = oqs.oqs_version()
    if have == LIBOQS_VERSION:
        return
    try:
        with open(oqs.oqs.native()._name, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except (OSError, TypeError):
        digest = None
    cache = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "pqhybrid")
    stamp = os.path.join(cache, f"selftest-{have}-{digest}.ok") if digest else None
    if stamp and os.path.exists(stamp):
        return
    import pqkat
    failures = pqkat.self_test(kems_from_oqs, [SIG_PQ], SIG_SLH)
    if failures:
        raise PQError(f"liboqs {have} is loaded (pinned: {LIBOQS_VERSION}) and its output differs: "
                      + "; ".join(failures[:3]) + ". Identities and files would not be compatible; "
                      "run build_deps.sh")
    print(f"note: liboqs {have} (pinned {LIBOQS_VERSION}) passed the known-answer self-test",
          file=sys.stderr)
    if stamp:
        try:
            os.makedirs(cache, exist_ok=True)
            open(stamp, "w").close()
        except OSError:
            pass


def fingerprint(pub):
    h = hashlib.sha3_256()
    for key in sorted(pub["kem"]):
        h.update(key.encode() + b"\0" + b64d(pub["kem"][key]))
    for key in ("x25519", "mldsa", "ed448", "slhdsa"):
        h.update(key.encode() + b"\0" + b64d(pub[key]))
    return h.hexdigest()


_fd_pass = None
_env_warned = False


def read_pass_fd(fd):
    """First line from a file descriptor, like gpg --passphrase-fd. Read once per run."""
    global _fd_pass
    if _fd_pass is None:
        data = b""
        while b"\n" not in data:
            try:
                chunk = os.read(fd, 4096)
            except OSError as e:
                raise PQError(f"cannot read passphrase from fd {fd}: {e.strerror}")
            if not chunk:
                break
            data += chunk
        _fd_pass = data.split(b"\n")[0].rstrip(b"\r").decode("utf-8", "strict")
    return _fd_pass


def get_pass(prompt, confirm=False):
    global _env_warned
    if PASS_FD is not None:
        pw = read_pass_fd(PASS_FD)
    elif os.environ.get("PQH_PASSPHRASE") is not None:
        pw = os.environ["PQH_PASSPHRASE"]
        if not _env_warned:
            _env_warned = True
            print("warning: PQH_PASSPHRASE is readable by other processes running as you "
                  "(/proc/<pid>/environ) and is inherited by child processes; prefer --passphrase-fd",
                  file=sys.stderr)
    else:
        pw = getpass.getpass(prompt)
        if confirm and getpass.getpass("Repeat passphrase: ") != pw:
            raise PQError("passphrases do not match")
    # applies to every source, so none can be used to make a weak key
    if len(pw) < MIN_PASS:
        raise PQError(f"passphrase must be at least {MIN_PASS} characters")
    return pw.encode()


# ---------------------------------------------------------------- files

def pub_path_for(sec_path, override):
    """Find the .pub that belongs to a .sec. Only the final extension is changed."""
    if override:
        return override
    base, ext = os.path.splitext(sec_path)
    if ext != ".sec":
        raise PQError(f"{sec_path} does not end in .sec; pass its public key with --pub")
    return base + ".pub"


def create_private(path):
    """Create a new file readable only by the owner. Refuses existing files and symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise PQError(f"{path} already exists; remove it and try again")
    return os.fdopen(fd, "wb")


def refuse_existing(path, force):
    if not force and os.path.lexists(path):
        raise PQError(f"{path} already exists; use --force to replace it")


class AtomicOutput:
    """An output file that has no name until commit().

    An unnamed O_TMPFILE in the target directory, readable only by the owner.
    commit() fsyncs it, gives it its name, then fsyncs the directory. If the process
    dies or anything fails before commit(), the kernel frees the data: no partial
    file, no unverified plaintext, nothing that blocks the next run.

    Without force, the name is created with link(), which fails atomically if the
    output already exists: nothing is ever overwritten, even by a racing writer.
    With force, the file is linked under a unique hidden name and renamed over the
    output (atomic replace).
    """

    def __init__(self, path, force=False):
        self.path, self.force = path, force
        self.dir = os.path.dirname(os.path.abspath(path))
        self.name = os.path.basename(path)
        self.f = None
        if not hasattr(os, "O_TMPFILE") or not os.path.isdir("/proc/self/fd"):
            raise PQError("pqhybrid needs Linux with O_TMPFILE and /proc to write output safely")

    def __enter__(self):
        refuse_existing(self.path, self.force)  # fail early; commit() re-checks atomically
        try:
            fd = os.open(self.dir, os.O_TMPFILE | os.O_WRONLY, 0o600)
        except OSError as e:
            if e.errno in (errno.EOPNOTSUPP, errno.EISDIR, errno.EINVAL):
                raise PQError(f"the filesystem holding {self.dir} does not support unnamed temporary files "
                              "(O_TMPFILE); write the output to ext4, btrfs, xfs or tmpfs")
            raise
        self.f = os.fdopen(fd, "wb")
        return self

    def write(self, data):
        self.f.write(data)

    def commit(self):
        self.f.flush()
        os.fsync(self.f.fileno())
        src = f"/proc/self/fd/{self.f.fileno()}"
        dfd = os.open(self.dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            if not self.force:
                try:
                    os.link(src, self.name, dst_dir_fd=dfd, follow_symlinks=True)
                except FileExistsError:
                    raise PQError(f"{self.path} was created by something else while pqhybrid was working; "
                                  "nothing was written (use --force to replace it)")
            else:
                for _ in range(100):
                    tmp = f".{self.name}.{secrets.token_hex(8)}.tmp"
                    try:
                        os.link(src, tmp, dst_dir_fd=dfd, follow_symlinks=True)
                        break
                    except FileExistsError:
                        continue
                else:
                    raise PQError("could not create a temporary name for the output")
                try:
                    os.replace(tmp, self.name, src_dir_fd=dfd, dst_dir_fd=dfd)
                except BaseException:
                    os.unlink(tmp, dir_fd=dfd)
                    raise
            os.fsync(dfd)  # make the new directory entry durable
        finally:
            os.close(dfd)

    def __exit__(self, *exc):
        if self.f:
            self.f.close()  # an uncommitted O_TMPFILE disappears here


# ---------------------------------------------------------------- key files

def seal_secret(plain, pw):
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(24)
    key = hash_secret_raw(pw, salt, hash_len=32, type=Type.ID, **ARGON)
    ct = crypto_aead_xchacha20poly1305_ietf_encrypt(plain, SEC_MAGIC, nonce, key)
    return SEC_MAGIC + salt + nonce + ct


def open_secret(blob, pw):
    if not blob.startswith(SEC_MAGIC):
        raise PQError("not a pqhybrid secret key file")
    o = len(SEC_MAGIC)
    salt, nonce, ct = blob[o:o + 16], blob[o + 16:o + 40], blob[o + 40:]
    key = hash_secret_raw(pw, salt, hash_len=32, type=Type.ID, **ARGON)
    try:
        return crypto_aead_xchacha20poly1305_ietf_decrypt(ct, SEC_MAGIC, nonce, key)
    except Exception:
        raise PQError("wrong passphrase or corrupted secret key file")


def generate_identity(verbose=False):
    """Fresh identity as (pub, sec) dicts of base64 strings; nothing written to disk."""
    pub, sec = {"kem": {}}, {"kem": {}}
    for alg in KEM_WANTED:
        with kem_for(alg) as kem:
            pub["kem"][alg] = b64e(kem.generate_keypair())
            sec["kem"][alg] = b64e(kem.export_secret_key())
        if verbose:
            print("generated", alg, f"({mceliece_backend()})" if alg == MCELIECE else "")
    xs = X25519PrivateKey.generate()
    pub["x25519"], sec["x25519"] = b64e(raw_pub(xs.public_key())), b64e(raw_priv(xs))
    with oqs.Signature(SIG_PQ) as sig:
        pub["mldsa"] = b64e(sig.generate_keypair())
        sec["mldsa"] = b64e(sig.export_secret_key())
    es = Ed448PrivateKey.generate()
    pub["ed448"], sec["ed448"] = b64e(raw_pub(es.public_key())), b64e(raw_priv(es))
    with oqs.Signature(OQS_SIGS["slhdsa"]) as s:
        pub["slhdsa"] = b64e(s.generate_keypair())
        sec["slhdsa"] = b64e(s.export_secret_key())
    pub["fingerprint"] = fingerprint(pub)
    return pub, sec


def cmd_keygen(a):
    check_algs()
    pw = get_pass("New passphrase (12+ chars): ", confirm=True)  # ask before the slow part
    os.makedirs(a.out, exist_ok=True)
    pub_path, sec_path = os.path.join(a.out, "identity.pub"), os.path.join(a.out, "identity.sec")
    if os.path.lexists(pub_path) or os.path.lexists(sec_path):
        raise PQError(f"an identity already exists in {a.out}")
    pub, sec = generate_identity(verbose=True)
    with create_private(sec_path) as f:
        f.write(seal_secret(json.dumps(sec).encode(), pw))
    with open(pub_path, "x") as f:
        json.dump(pub, f)
    print("public :", pub_path)
    print("secret :", sec_path, "(encrypted with Argon2id + XChaCha20-Poly1305)")
    print("fingerprint:", pub["fingerprint"])


def cmd_genpsk(a):
    with create_private(a.file) as f:
        f.write(secrets.token_bytes(32))
    print("wrote 256-bit PSK to", a.file, "- share it out of band, never over the same channel")


def load_pub(path):
    with open(path, "rb") as f:
        raw = f.read()
    try:
        pub = json.loads(raw)
        if not isinstance(pub, dict) or not isinstance(pub.get("kem"), dict) \
                or not set(KEM_WANTED) <= set(pub["kem"]):
            raise ValueError("missing keys")
        fp = fingerprint(pub)
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
        raise PQError(f"{path}: not a valid pqhybrid public key file")
    if fp != pub.get("fingerprint"):
        # a checksum stored in the same file only catches accidental damage
        raise PQError(f"{path}: fingerprint does not match contents (file corrupted)")
    return pub


def load_sec(path):
    with open(path, "rb") as f:
        blob = f.read()
    pw = get_pass("Passphrase: ")
    plain = open_secret(blob, pw)
    try:
        sec = json.loads(plain)
        if not isinstance(sec, dict) or not isinstance(sec.get("kem"), dict):
            raise ValueError("missing keys")
    except (ValueError, UnicodeDecodeError):
        raise PQError(f"{path}: secret key file is damaged")
    return sec


PAIR_TEST_MSG = b"pqhybrid key pair check"


def check_pair(sec, pub, pub_path):
    """Prove every public key in the .pub file belongs to this secret key.

    X25519/Ed448: derive the public key. Each KEM: encapsulate to the public key
    and decapsulate with the secret key. ML-DSA: sign with the secret key and
    verify with the public key. A mismatched KEM key decapsulates to a different
    secret (implicit rejection), so it is caught here instead of silently
    producing files nobody can open.
    """
    try:
        bad = _pair_problems(sec, pub)
    except (ValueError, KeyError, TypeError, RuntimeError) as e:
        raise PQError(f"{pub_path}: key files are damaged or do not match ({type(e).__name__})")
    if bad:
        raise PQError(f"{pub_path} does not match the secret key ({', '.join(bad)})")


def _pair_problems(sec, pub):
    bad = []
    if raw_pub(X25519PrivateKey.from_private_bytes(b64d(sec["x25519"])).public_key()) != b64d(pub["x25519"]):
        bad.append("X25519")
    if raw_pub(Ed448PrivateKey.from_private_bytes(b64d(sec["ed448"])).public_key()) != b64d(pub["ed448"]):
        bad.append("Ed448")
    for alg in KEM_WANTED:
        with kem_for(alg) as k:
            ct, ss = k.encap_secret(b64d(pub["kem"][alg]))
        with kem_for(alg, b64d(sec["kem"][alg])) as k:
            if k.decap_secret(ct) != ss:
                bad.append(alg)
    with oqs.Signature(SIG_PQ, b64d(sec["mldsa"])) as s:
        sig = s.sign(PAIR_TEST_MSG)
    with oqs.Signature(SIG_PQ) as v:
        if not v.verify(PAIR_TEST_MSG, sig, b64d(pub["mldsa"])):
            bad.append(SIG_PQ)
    # SLH-DSA: a test signature costs ~0.7 s, but the secret key embeds the public
    # key (FIPS 205: SK.seed | SK.prf | PK.seed | PK.root), so compare that instead
    sk, pk = b64d(sec["slhdsa"]), b64d(pub["slhdsa"])
    if len(sk) != 128 or sk[64:] != pk:
        bad.append(SIG_NAMES["slhdsa"])
    return bad


def load_psk(path):
    if not path:
        return None
    with open(path, "rb") as f:
        psk = f.read()
    if len(psk) != 32:
        raise PQError("PSK file must be exactly 32 bytes")
    return psk


# ---------------------------------------------------------------- core crypto

def lp(b):
    return struct.pack(">I", len(b)) + b


def derive(secrets_list, psk, salt, header_hash):
    """HKDF over every shared secret in a fixed order, bound to the header hash."""
    ikm = b"".join(lp(s) for s in secrets_list) + lp(psk or b"")
    okm = HKDF(
        algorithm=hashes.SHA512(), length=64, salt=salt,
        info=b"pqhybrid-v3 keys" + header_hash,
    ).derive(ikm)
    return okm[:32], okm[32:]


@functools.lru_cache(maxsize=None)
def sig_len(kind):
    if kind == "ed448":
        return ED448_SIG
    with oqs.Signature(OQS_SIGS[kind]) as s:
        return s.details["length_signature"]


def sign_all(sec, msg):
    out = []
    for kind in SIG_KINDS:
        if kind == "ed448":
            out.append(Ed448PrivateKey.from_private_bytes(b64d(sec["ed448"])).sign(msg))
        else:
            with oqs.Signature(OQS_SIGS[kind], b64d(sec[kind])) as s:
                out.append(s.sign(msg))
    return out


def verify_all(sender_pub, msg, sigs, what=""):
    """EVERY signature must verify."""
    for kind, sig in zip(SIG_KINDS, sigs, strict=True):
        name = SIG_NAMES[kind]
        if kind == "ed448":
            try:
                Ed448PublicKey.from_public_bytes(b64d(sender_pub["ed448"])).verify(sig, msg)
            except InvalidSignature:
                raise PQError(f"{what}{name} signature invalid")
        else:
            with oqs.Signature(OQS_SIGS[kind]) as v:
                if not v.verify(msg, sig, b64d(sender_pub[kind])):
                    raise PQError(f"{what}{name} signature invalid")


def trailer_digest(header_hash, content_hash):
    return hashlib.sha3_512(b"pqhybrid-v3 trailer\0" + header_hash + content_hash).digest()


def chunk_aad(header_hash, idx, final):
    return header_hash + struct.pack(">QB", idx, 1 if final else 0)


def seal_chunk(key_a, key_b, header_hash, idx, final, plain):
    aad = chunk_aad(header_hash, idx, final)
    n_in = secrets.token_bytes(12)
    inner = n_in + AESGCMSIV(key_a).encrypt(n_in, plain, aad)
    n_out = secrets.token_bytes(24)
    return n_out + crypto_aead_xchacha20poly1305_ietf_encrypt(inner, aad, n_out, key_b)


def open_chunk(key_a, key_b, header_hash, idx, final, blob):
    aad = chunk_aad(header_hash, idx, final)
    try:
        inner = crypto_aead_xchacha20poly1305_ietf_decrypt(blob[24:], aad, blob[:24], key_b)
        return AESGCMSIV(key_a).decrypt(inner[:12], inner[12:], aad)
    except Exception as e:
        raise PQError(f"chunk {idx} failed authentication (tampered, truncated or wrong key)") from e


def cmd_encrypt(a):
    check_algs()
    refuse_existing(a.output, a.force)  # before asking for a passphrase
    rpub = load_pub(a.to)
    sec = load_sec(a.sign)
    sender_pub_path = pub_path_for(a.sign, a.pub)
    sender_pub = load_pub(sender_pub_path)
    check_pair(sec, sender_pub, sender_pub_path)
    psk = load_psk(a.psk)
    n = encrypt_to(a.input, a.output, rpub, sec, sender_pub, psk, a.force)
    print(f"encrypted {a.input} -> {a.output} ({n} chunk(s))")


def encrypt_to(in_path, out_path, rpub, sec, sender_pub, psk, force=False):
    """Encrypt in_path for rpub, signed by sec, with already-loaded keys. Returns chunk count."""
    shared, kem_cts = [], {}
    for alg in KEM_WANTED:
        with kem_for(alg) as kem:
            ct, ss = kem.encap_secret(b64d(rpub["kem"][alg]))
        kem_cts[alg] = b64e(ct)
        shared.append(ss)
    eph = X25519PrivateKey.generate()
    shared.append(eph.exchange(X25519PublicKey.from_public_bytes(b64d(rpub["x25519"]))))

    salt = secrets.token_bytes(32)
    header = json.dumps({
        "v": 3, "kem_ct": kem_cts, "x25519_eph": b64e(raw_pub(eph.public_key())),
        "recipient": rpub["fingerprint"], "sender": sender_pub["fingerprint"],
        "psk": psk is not None, "salt": b64e(salt), "chunk": CHUNK,
        "cascade": ["AES-256-GCM-SIV", "XChaCha20-Poly1305"],
    }, sort_keys=True, separators=(",", ":")).encode()
    header_hash = hashlib.sha3_512(MAGIC + header).digest()
    sigs = sign_all(sec, header_hash)
    key_a, key_b = derive(shared, psk, salt, header_hash)

    with open(in_path, "rb") as fin, AtomicOutput(out_path, force) as fout:
        fout.write(MAGIC + lp(header) + b"".join(lp(s) for s in sigs))
        content = hashlib.sha3_512()
        idx, cur = 0, fin.read(CHUNK)
        while True:
            nxt = fin.read(CHUNK)
            final = not nxt
            record = lp(seal_chunk(key_a, key_b, header_hash, idx, final, cur))
            content.update(record)
            fout.write(record)
            if final:
                break
            idx, cur = idx + 1, nxt
        # end-of-chunks marker, then the trailer signing header + every chunk
        tsigs = sign_all(sec, trailer_digest(header_hash, content.digest()))
        fout.write(lp(b"") + b"".join(lp(s) for s in tsigs))
        fout.commit()
    return idx + 1


def read_lp(f, limit):
    raw = f.read(4)
    if len(raw) < 4:
        raise PQError("file truncated")
    (n,) = struct.unpack(">I", raw)
    if n > limit:
        raise PQError("corrupt length field")
    data = f.read(n)
    if len(data) != n:
        raise PQError("file truncated")
    return data


HEADER_KEYS = {"v", "kem_ct", "x25519_eph", "recipient", "sender", "psk", "salt", "chunk", "cascade"}
CASCADE = ["AES-256-GCM-SIV", "XChaCha20-Poly1305"]
CHUNK_OVERHEAD = 24 + 16 + 12 + 16  # XChaCha nonce+tag, AES-GCM-SIV nonce+tag
MAX_HEADER = 1 << 20  # real headers are ~70 KB
ED448_SIG = 114


@functools.lru_cache(maxsize=None)
def kem_ct_len(alg):
    if alg == MCELIECE and mceliece_backend() == "libmceliece":
        return LibMcEliece.CT
    with oqs.KeyEncapsulation(alg) as k:
        return k.details["length_ciphertext"]


def b64_exact(value, length, what):
    if not isinstance(value, str):
        raise PQError(f"malformed header: {what} is not a string")
    try:
        raw = b64d(value)
    except ValueError:
        raise PQError(f"malformed header: {what} is not valid base64")
    if len(raw) != length:
        raise PQError(f"malformed header: {what} has the wrong length")
    return raw


def parse_header(header):
    """Strictly validate a (signed) header. Anything unexpected is a PQError."""
    # A real header nests two levels (2x '{', 1x '['), and none of its values can
    # contain brackets. Refuse deep nesting before the recursive JSON parser sees it.
    if header.count(b"{") + header.count(b"[") > 8:
        raise PQError("malformed header: too deeply nested")

    def no_constants(name):
        raise ValueError(f"non-standard JSON constant {name}")
    try:
        h = json.loads(header, parse_constant=no_constants)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise PQError("malformed header: not JSON")
    if not isinstance(h, dict) or set(h) != HEADER_KEYS:
        raise PQError("malformed header: wrong fields")
    if type(h["v"]) is not int or h["v"] != 3 or h["cascade"] != CASCADE:
        raise PQError("unsupported format")
    if type(h["chunk"]) is not int or h["chunk"] != CHUNK:
        raise PQError("unsupported chunk size")
    if type(h["psk"]) is not bool:
        raise PQError("malformed header: psk flag")
    for who in ("recipient", "sender"):
        fp = h[who]
        if not isinstance(fp, str) or len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
            raise PQError(f"malformed header: {who} fingerprint")
    if not isinstance(h["kem_ct"], dict) or set(h["kem_ct"]) != set(KEM_WANTED):
        raise PQError("malformed header: KEM ciphertexts")
    return {
        "h": h,
        "kem_ct": {alg: b64_exact(h["kem_ct"][alg], kem_ct_len(alg), alg) for alg in KEM_WANTED},
        "x25519_eph": b64_exact(h["x25519_eph"], 32, "X25519 key"),
        "salt": b64_exact(h["salt"], 32, "salt"),
    }


def read_sig(f, length, what):
    sig = read_lp(f, length)
    if len(sig) != length:
        raise PQError(f"{what} signature has the wrong length")
    return sig


def decrypt_to(in_path, out_path, sec, my_pub, sender_pub, psk, force=False):
    """Decrypt in_path to out_path with already-loaded keys. Returns the chunk count.

    Nothing appears at out_path unless every check passed (see AtomicOutput).
    """
    refuse_existing(out_path, force)  # before any work
    out = AtomicOutput(out_path, force)
    with open(in_path, "rb") as fin:
        magic = fin.read(len(MAGIC))
        if magic != MAGIC:
            if magic.startswith(b"PQHYB"):
                raise PQError("older pqhybrid file format; this release only reads format v3 "
                              "(decrypt it with the release that made it)")
            raise PQError("not a pqhybrid file")
        header = read_lp(fin, MAX_HEADER)
        sigs = [read_sig(fin, sig_len(k), SIG_NAMES[k]) for k in SIG_KINDS]
        header_hash = hashlib.sha3_512(MAGIC + header).digest()

        # authenticity first: ALL header signatures must verify before any secret is used
        verify_all(sender_pub, header_hash, sigs)

        p = parse_header(header)
        h = p["h"]
        if h["recipient"] != my_pub["fingerprint"]:
            raise PQError("file was not encrypted for this identity")
        if h["sender"] != sender_pub["fingerprint"]:
            raise PQError("sender fingerprint does not match the key you supplied")
        if h["psk"] and psk is None:
            raise PQError("this file needs the PSK (--psk)")
        if not h["psk"] and psk is not None:
            raise PQError("file was made without a PSK")

        shared = []
        for alg in KEM_WANTED:
            with kem_for(alg, b64d(sec["kem"][alg])) as kem:
                shared.append(kem.decap_secret(p["kem_ct"][alg]))
        xs = X25519PrivateKey.from_private_bytes(b64d(sec["x25519"]))
        try:
            shared.append(xs.exchange(X25519PublicKey.from_public_bytes(p["x25519_eph"])))
        except ValueError:  # low-order point
            raise PQError("malformed header: X25519 key")
        key_a, key_b = derive(shared, psk, p["salt"], header_hash)

        idx, limit = 0, CHUNK + CHUNK_OVERHEAD
        content = hashlib.sha3_512()
        cur = read_lp(fin, limit)
        if not cur:
            raise PQError("file has no chunks")
        # plaintext goes to a file with no name; it is named only once everything verified
        with out as fout:
            while True:
                nxt = read_lp(fin, limit)  # an empty record ends the chunks
                final = not nxt
                content.update(lp(cur))
                fout.write(open_chunk(key_a, key_b, header_hash, idx, final, cur))
                if final:
                    break
                idx, cur = idx + 1, nxt
            tsigs = [read_sig(fin, sig_len(k), "trailer " + SIG_NAMES[k]) for k in SIG_KINDS]
            if fin.read(1):
                raise PQError("unexpected data after the trailer")
            verify_all(sender_pub, trailer_digest(header_hash, content.digest()), tsigs, what="contents: ")
            fout.commit()
    return idx + 1


def cmd_decrypt(a):
    check_algs()
    refuse_existing(a.output, a.force)  # before asking for a passphrase
    sec = load_sec(a.secret)
    my_pub_path = pub_path_for(a.secret, a.pub)
    my_pub = load_pub(my_pub_path)
    check_pair(sec, my_pub, my_pub_path)
    sender_pub = load_pub(a.sender)
    psk = load_psk(a.psk)
    n = decrypt_to(a.input, a.output, sec, my_pub, sender_pub, psk, a.force)
    print(f"decrypted {a.input} -> {a.output} ({n} chunk(s)), header and contents signed by sender")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"pqhybrid {__version__}")
    p.add_argument("--passphrase-fd", type=int, metavar="N",
                   help="read the passphrase from file descriptor N (first line), like gpg")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="create an identity (public + passphrase-sealed secret)")
    k.add_argument("--out", required=True)
    g = sub.add_parser("genpsk", help="create a 256-bit pre-shared key file")
    g.add_argument("file")
    e = sub.add_parser("encrypt")
    e.add_argument("input"); e.add_argument("output")
    e.add_argument("--to", required=True, help="recipient identity.pub")
    e.add_argument("--sign", required=True, help="your identity.sec")
    e.add_argument("--pub", help="your identity.pub (default: beside --sign)")
    e.add_argument("--psk")
    e.add_argument("--force", action="store_true", help="replace the output if it exists")
    d = sub.add_parser("decrypt")
    d.add_argument("input"); d.add_argument("output")
    d.add_argument("--secret", required=True, help="your identity.sec")
    d.add_argument("--pub", help="your identity.pub (default: beside --secret)")
    d.add_argument("--sender", required=True, help="sender identity.pub you trust")
    d.add_argument("--psk")
    d.add_argument("--force", action="store_true", help="replace the output if it exists")
    a = p.parse_args()
    global PASS_FD
    PASS_FD = a.passphrase_fd
    try:
        {"keygen": cmd_keygen, "genpsk": cmd_genpsk, "encrypt": cmd_encrypt, "decrypt": cmd_decrypt}[a.cmd](a)
    except PQError as ex:
        sys.exit(f"error: {ex}")
    except OSError as ex:
        sys.exit(f"error: {ex.strerror or ex}: {ex.filename or ''}".rstrip(": "))
    except KeyboardInterrupt:
        sys.exit("interrupted")
    except Exception:  # noqa: BLE001 - everything expected is a PQError; anything else is a bug
        import traceback
        traceback.print_exc()
        sys.exit("internal error: this is a bug in pqhybrid, not a problem with your input. "
                 "Please report it with the traceback above.")


if __name__ == "__main__":
    main()
