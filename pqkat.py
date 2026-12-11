# SPDX-License-Identifier: GPL-3.0-only
"""Known-answer tests for the liboqs algorithms pqhybrid uses.

Shared by pqhybrid's startup self-test (run when the loaded liboqs is not the
pinned version) and by test_kat.py.

  KEMs, ML-DSA-87 : rebuild liboqs's NIST-format KAT output with the NIST
                    AES-256-CTR DRBG as the random source and compare its SHA-256
                    with liboqs 0.17.0 tests/KATs/*/kats.json
  SLH-DSA         : NIST ACVP (FIPS 205) vectors in vectors/, fed through the same
                    random-source hook (key generation seeds, signing randomness)

The deterministic random source is only ever active inside deterministic_rng(),
which restores the system RNG on exit and checks that it really is random again.
"""
import contextlib
import ctypes as ct
import hashlib
import json
import os
import warnings

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import oqs
    import oqs.rand

HERE = os.path.dirname(os.path.abspath(__file__))
SLH_VECTORS = os.path.join(HERE, "vectors", "slh_dsa_sha2_256s_acvp.json")

# (first vector, all vectors) - liboqs 0.17.0, tests/KATs/{kem,sig}/kats.json
EXPECTED = {
    "ML-KEM-1024": ("f580d851e5fb27e6876e5e203fa18be4cdbfd49e05d48fec3d3992c8f43a13e6",
        "81d1ae0468f62154885b6f2a293c0eb48f9339645357a88bbbc186c57ab0ace0"),
    "FrodoKEM-1344-AES": ("181fd24bb8f6b0ceb753f377e84ef8c6c376ac195ea0e6de432f20a89048527a",
        "fddacddcae214d7c578ca311abe692bd0e6234fbf45fe9bcd5aa9867a7eebd5b"),
    "HQC-5": ("80fddaba6f95e1ed6ca1b155e5808fee6da1fafdff8d442af8155f548c833c71",
        "6d7bf466c6284ea08e39f6149a6b3bef90987f1c88c0392449e5065eb71ffe02"),
    "Classic-McEliece-6688128": ("4c825bf86378d76b197caca6f957942c0cc98b50ce4a6b26cad6efa25d1d20c6",
        "e770433a0594f0a3ec95892370eadce1ab6b298b5ebbf5c8b2ff475f8f6406f6"),
    "ML-DSA-87": ("4537905d2aabcf302fab2f242baed293459ecda7c230e6a67063b02c7e2840ed",
        "12382114979d5b64436aebfe6db02d61c07859429233105e936752cb77cc585a"),
}


# ---------------------------------------------------------------- random source hook

class NistDrbg:
    """AES-256 CTR_DRBG exactly as in NIST's rng.c / liboqs rand_nist.c."""

    def seed(self, entropy):
        assert len(entropy) == 48
        self.key, self.v = bytes(32), bytes(16)
        self._update(entropy)

    def _block(self):
        self.v = ((int.from_bytes(self.v, "big") + 1) % (1 << 128)).to_bytes(16, "big")
        enc = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        return enc.update(self.v) + enc.finalize()

    def _update(self, provided):
        temp = b"".join(self._block() for _ in range(3))
        if provided is not None:
            temp = bytes(a ^ b for a, b in zip(temp, provided))
        self.key, self.v = temp[:32], temp[32:]

    def randombytes(self, n):
        out = b""
        while len(out) < n:
            out += self._block()
        self._update(None)
        return out[:n]


class Feed:
    """Hands out exactly the bytes a test vector says the algorithm will draw."""

    def __init__(self):
        self.buf = bytearray()

    def randombytes(self, n):
        if len(self.buf) < n:
            raise AssertionError(f"algorithm drew {n} random bytes, vector supplies {len(self.buf)}")
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


_source = None


@ct.CFUNCTYPE(None, ct.POINTER(ct.c_uint8), ct.c_size_t)
def _callback(buf, n):
    ct.memmove(buf, _source.randombytes(n), n)


@contextlib.contextmanager
def deterministic_rng(source):
    global _source
    _source = source
    oqs.oqs.native().OQS_randombytes_custom_algorithm(_callback)
    try:
        yield source
    finally:
        oqs.rand.randombytes_switch_algorithm("system")
        _source = None
        a, b = oqs.rand.randombytes(32), oqs.rand.randombytes(32)
        if a == b:  # never continue with a deterministic generator
            raise SystemExit("FATAL: liboqs random source did not return to the system RNG")


# ---------------------------------------------------------------- KEM / ML-DSA KATs

def _hexline(label, b):
    return f"{label} = {b.hex().upper() if b else '00'}\n"


def kat_hash(alg, count_max, sign):
    """Rebuild liboqs's KAT response text for one algorithm and return its SHA-256."""
    drbg = NistDrbg()
    out = []
    with deterministic_rng(drbg):
        drbg.seed(bytes(range(48)))
        for count in range(count_max):
            out.append(f"count = {count}\n")
            seed = drbg.randombytes(48)
            out.append(_hexline("seed", seed))
            if sign:
                msg_len = 33 * (count + 1)
                out.append(f"mlen = {msg_len}\n")
                msg = drbg.randombytes(msg_len)
                out.append(_hexline("msg", msg))
            saved = (drbg.key, drbg.v)
            drbg.seed(seed)
            if sign:
                with oqs.Signature(alg) as s:
                    pk = s.generate_keypair()
                    sk = s.export_secret_key()
                    sig = s.sign(msg)
                    if not s.verify(msg, sig, pk):
                        raise AssertionError(f"{alg}: signature did not verify")
                sm = sig + msg  # ML-DSA KAT format: signature || message
                out += [_hexline("pk", pk), _hexline("sk", sk), f"smlen = {len(sm)}\n", _hexline("sm", sm)]
            else:
                with oqs.KeyEncapsulation(alg) as k:
                    pk = k.generate_keypair()
                    sk = k.export_secret_key()
                    ctxt, ss = k.encap_secret(pk)
                    if k.decap_secret(ctxt) != ss:
                        raise AssertionError(f"{alg}: decapsulated secret differs")
                out += [_hexline("pk", pk), _hexline("sk", sk), _hexline("ct", ctxt), _hexline("ss", ss)]
            if count != count_max - 1:
                out.append("\n")
            drbg.key, drbg.v = saved
    return hashlib.sha256("".join(out).encode()).hexdigest()


def check_kat(alg, full=False):
    """Returns None on success, else a short reason."""
    if alg not in EXPECTED:
        return "no expected KAT hash"
    n = (10 if "McEliece" in alg else 100) if full else 1
    try:
        got = kat_hash(alg, n, sign=alg.startswith("ML-DSA"))
    except Exception as e:  # noqa: BLE001 - missing algorithm, failed round trip, ...
        return str(e)
    want = EXPECTED[alg][1 if full else 0]
    return None if got == want else f"got {got[:16]}..., want {want[:16]}..."


# ---------------------------------------------------------------- SLH-DSA (ACVP)

def check_slh_acvp(alg, quick=False):
    """NIST ACVP key generation, signing and verification vectors. Returns (passed, total, failures)."""
    with open(SLH_VECTORS) as f:
        v = json.load(f)
    if v["liboqs_name"] != alg:
        return 0, 1, [f"vectors are for {v['liboqs_name']}, not {alg}"]
    h = bytes.fromhex
    keygen = v["keyGen"][:1] if quick else v["keyGen"]
    siggen = [] if quick else v["sigGen"]  # each signature takes ~0.7 s
    sigver = [t for t in v["sigVer"] if t["testPassed"]][:1] + [t for t in v["sigVer"] if not t["testPassed"]][:1] \
        if quick else v["sigVer"]
    passed, fails = 0, []
    feed = Feed()
    with deterministic_rng(feed):
        for t in keygen:
            feed.buf[:] = h(t["skSeed"]) + h(t["skPrf"]) + h(t["pkSeed"])
            with oqs.Signature(alg) as s:
                pk, sk = s.generate_keypair(), s.export_secret_key()
            ok = pk == h(t["pk"]) and sk == h(t["sk"]) and not feed.buf
            passed += ok
            if not ok:
                fails.append(f"keyGen tc{t['tcId']}")
        for t in siggen:
            sk = h(t["sk"])
            # deterministic signing uses PK.seed as its randomness (FIPS 205)
            feed.buf[:] = sk[64:96] if t["deterministic"] else h(t["additionalRandomness"])
            with oqs.Signature(alg, sk) as s:
                sig = s.sign_with_ctx_str(h(t["message"]), h(t["context"]))
            ok = sig == h(t["signature"])
            passed += ok
            if not ok:
                fails.append(f"sigGen tc{t['tcId']}")
    with oqs.Signature(alg) as s:
        for t in sigver:
            ok = s.verify_with_ctx_str(h(t["message"]), h(t["signature"]), h(t["context"]), h(t["pk"])) \
                == t["testPassed"]
            passed += ok
            if not ok:
                fails.append(f"sigVer tc{t['tcId']} ({t['reason']})")
    return passed, len(keygen) + len(siggen) + len(sigver), fails


# ---------------------------------------------------------------- self-test

def self_test(kems, sig_algs, slh_alg):
    """Quick check (first vector per algorithm) used when liboqs is not the pinned version.
    Returns a list of failure descriptions; empty means the library matches."""
    failures = []
    for alg in list(kems) + list(sig_algs):
        why = check_kat(alg)
        if why:
            failures.append(f"{alg}: {why}")
    passed, total, fails = check_slh_acvp(slh_alg, quick=True)
    failures += [f"{slh_alg}: {f}" for f in fails]
    return failures
