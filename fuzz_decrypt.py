# SPDX-License-Identifier: GPL-3.0-only
"""Fuzz pqhybrid's decrypt path.

Three kinds of attacker, mixed at random:
  raw     - corrupts real files byte by byte (exercises everything before the
            signature check: framing, length fields, signature parsing)
  header  - a malicious *sender*: mutates the header JSON and validly re-signs it
            (exercises the strict header parser that runs after the signatures)
  stream  - a malicious sender who knows the file keys: builds arbitrary chunk
            sequences and signs a trailer over them. Exact oracle: decrypt must
            accept precisely the well-formed streams, with exactly the right output.

Every case must end in either success with the expected plaintext, or a clean
PQError with no output file and no .partial left behind. Anything else (another
exception, a wrong acceptance, a false rejection, a leftover file, a case over
10 s) is a finding, saved with the inputs needed to reproduce it.

    python3 fuzz_decrypt.py --seconds 300            # run for 5 minutes
    python3 fuzz_decrypt.py --seed 7 --case 1234     # replay one case
"""
import argparse
import hashlib
import json
import os
import random
import shutil
import struct
import sys
import tempfile
import time
import traceback
import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import pqhybrid as pq
from pqhybrid import PQError, lp

SLOW = 10.0


# ---------------------------------------------------------------- setup

class Ctx:
    pass


def file_keys(sec, b, psk):
    """What any holder of the recipient key can compute: the file keys and header hash."""
    o = len(pq.MAGIC)
    (n,) = struct.unpack(">I", b[o:o + 4])
    header = b[o + 4:o + 4 + n]
    hh = hashlib.sha3_512(b[:o] + header).digest()
    h = json.loads(header)
    shared = []
    for alg in pq.KEM_WANTED:
        with pq.kem_for(alg, pq.b64d(sec["kem"][alg])) as k:
            shared.append(k.decap_secret(pq.b64d(h["kem_ct"][alg])))
    xs = pq.X25519PrivateKey.from_private_bytes(pq.b64d(sec["x25519"]))
    shared.append(xs.exchange(pq.X25519PublicKey.from_public_bytes(pq.b64d(h["x25519_eph"]))))
    return pq.derive(shared, psk, pq.b64d(h["salt"]), hh), hh


def split_file(b):
    """File -> (header bytes, end of header+sigs, chunk records [bytes], trailer start)."""
    o = len(pq.MAGIC)
    fields = []
    for _ in range(1 + len(pq.SIG_KINDS)):
        (n,) = struct.unpack(">I", b[o:o + 4]); fields.append(b[o + 4:o + 4 + n]); o += 4 + n
    head, recs = o, []
    while True:
        (n,) = struct.unpack(">I", b[o:o + 4])
        if n == 0:
            return fields[0], head, recs, o + 4
        recs.append(b[o + 4:o + 4 + n]); o += 4 + n


def records(b):
    """Flat list of (offset, length) for every length-prefixed record (any format, tolerant)."""
    out, o = [], len(pq.MAGIC)
    while o + 4 <= len(b):
        (n,) = struct.unpack(">I", b[o:o + 4])
        if o + 4 + n > len(b):
            break
        out.append((o, n)); o += 4 + n
    return out


def setup(work):
    c = Ctx()
    c.work = work
    c.sig_cache = {}
    c.a_pub, c.a_sec = pq.generate_identity()
    c.b_pub, c.b_sec = pq.generate_identity()
    c.psk = os.urandom(32)
    c.seeds = []
    for name, plain in (("empty", b""), ("tiny", b"hello"), ("small", os.urandom(3000)),
                        ("two-chunk", os.urandom(pq.CHUNK + 777))):
        src, dst = os.path.join(work, name), os.path.join(work, name + ".pqh")
        with open(src, "wb") as f:
            f.write(plain)
        pq.encrypt_to(src, dst, c.b_pub, c.a_sec, c.a_pub, c.psk)
        with open(dst, "rb") as f:
            c.seeds.append((name, f.read(), plain))
    return c


# ---------------------------------------------------------------- raw mutations

INTERESTING_LEN = [0, 1, 3, 4, 67, 68, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, pq.CHUNK,
                   pq.CHUNK + 68, pq.CHUNK + 69, 1 << 20, (1 << 20) + 1]


def mutate_raw(rng, c, b):
    b = bytearray(b)
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(10)
        if op == 0 and b:
            for _ in range(rng.randint(1, 8)):
                b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        elif op == 1 and b:
            b[rng.randrange(len(b))] = rng.randrange(256)
        elif op == 2:
            i = rng.randrange(len(b) + 1)
            b[i:i] = os.urandom(rng.choice([1, 4, rng.randint(1, 300)]))
        elif op == 3 and b:
            i = rng.randrange(len(b)); del b[i:i + rng.randint(1, 300)]
        elif op == 4:
            del b[rng.randrange(len(b) + 1):]
        elif op == 5 and b:
            i = rng.randrange(len(b)); j = min(len(b), i + rng.randint(1, 500)); b[j:j] = b[i:j]
        elif op == 6:
            other = rng.choice(c.seeds)[1]
            i, j = rng.randrange(len(b) + 1), rng.randrange(len(other) + 1)
            b = b[:i] + bytearray(other[j:j + rng.randint(1, 5000)])
        elif op in (7, 8):  # length fields
            recs = records(bytes(b))
            if recs:
                o, n = rng.choice(recs)
                val = rng.choice(INTERESTING_LEN + [n + 1, max(0, n - 1), n * 2])
                b[o:o + 4] = struct.pack(">I", val & 0xFFFFFFFF)
        elif op == 9:  # swap / duplicate / drop whole records
            recs = records(bytes(b))
            if len(recs) >= 2:
                (o1, n1), (o2, n2) = sorted(rng.sample(recs, 2))
                r1, r2 = bytes(b[o1:o1 + 4 + n1]), bytes(b[o2:o2 + 4 + n2])
                kind = rng.randrange(3)
                if kind == 0:
                    b = b[:o1] + r2 + b[o1 + 4 + n1:o2] + r1 + b[o2 + 4 + n2:]
                elif kind == 1:
                    b[o2:o2] = r1
                else:
                    del b[o1:o1 + 4 + n1]
    return bytes(b)


# ---------------------------------------------------------------- malicious sender: header

def weird_value(rng):
    return rng.choice([None, True, False, 0, -1, 1, 2 ** 64, -2 ** 63, 1e308, float("nan"),
                       "", "A" * rng.randint(1, 5000), "AAAA", "!!!!", [], {}, [1, 2], {"a": 1},
                       "\u0000", "é", pq.CHUNK, str(pq.CHUNK)])


def sigs_for(c, msg):
    """Current-format signatures. SLH-DSA signing costs ~0.7 s, so signatures are cached
    per message (the fuzzer re-signs the same few headers/trailers many times)."""
    if msg not in c.sig_cache:
        if len(c.sig_cache) > 4096:
            c.sig_cache.clear()
        c.sig_cache[msg] = b"".join(lp(s) for s in pq.sign_all(c.a_sec, msg))
    return c.sig_cache[msg]


def resign(c, header_bytes, magic, chunk_recs, terminator=True):
    hh = hashlib.sha3_512(magic + header_bytes).digest()
    body = b"".join(lp(r) for r in chunk_recs)
    return magic + lp(header_bytes) + sigs_for(c, hh) + body + (lp(b"") if terminator else b"") \
        + sigs_for(c, pq.trailer_digest(hh, hashlib.sha3_512(body).digest()))


def mutate_header(rng, c, b):
    header, _, recs, _ = split_file(b)
    op = rng.randrange(8)
    if op == 7:  # raw header bytes
        kind = rng.randrange(4)
        if kind == 0:
            depth = rng.choice([100, 2000, 100000])
            new = b"[" * depth + b"]" * depth
        elif kind == 1:
            new = b"\xff\xfe" + header[2:]
        elif kind == 2:
            new = header[:rng.randrange(len(header))]
        else:
            new = b'{"v":2}' + b" " * rng.choice([10, (1 << 20) - 7, 1 << 20])
        return resign(c, new, pq.MAGIC, recs)
    h = json.loads(header)
    if op == 0:
        del h[rng.choice(sorted(h))]
    elif op == 1:
        h[rng.choice(["extra", "V", "kem_ct2"])] = weird_value(rng)
    elif op == 2:
        h[rng.choice(sorted(h))] = weird_value(rng)
    elif op == 3:
        alg = rng.choice(pq.KEM_WANTED)
        raw = pq.b64d(h["kem_ct"][alg])
        h["kem_ct"][alg] = rng.choice([pq.b64e(raw[:-1]), pq.b64e(raw + b"\0"), "not base64!",
                                       pq.b64e(b""), weird_value(rng)])
    elif op == 4:
        h["x25519_eph"] = rng.choice([pq.b64e(bytes(32)), pq.b64e(b"\x01" + bytes(31)),
                                      pq.b64e(os.urandom(31)), "====", weird_value(rng)])
    elif op == 5:
        h["chunk"] = rng.choice([0, 1, -1, pq.CHUNK - 1, pq.CHUNK * 4096, 2 ** 40, True, str(pq.CHUNK)])
    else:
        h["kem_ct"] = rng.choice([{}, [], None, dict(list(h["kem_ct"].items())[:-1])])
    try:
        new = json.dumps(h, sort_keys=rng.random() < 0.5, separators=(",", ":")).encode()
    except (TypeError, ValueError):
        new = header
    return resign(c, new, pq.MAGIC, recs)


# ---------------------------------------------------------------- malicious sender: chunk stream

def mutate_stream(rng, c, b):
    """Returns (file bytes, expected plaintext or None if decrypt must reject)."""
    _, head, _, _ = split_file(b)
    (ka, kb), hh = file_keys(c.b_sec, b, c.psk)
    n = rng.randint(1, 4)
    recs, out, canonical = [], b"", True
    for i in range(n):
        kind = rng.choices(["good", "idx", "final", "random", "empty", "big"], [70, 8, 8, 6, 4, 2])[0]
        idx, final = i, i == n - 1
        data = os.urandom(rng.choice([0, 1, rng.randint(0, 2000)]))
        if kind == "idx":
            idx = i + rng.choice([1, 2, 2 ** 63]); canonical = False
        elif kind == "final":
            final = not final; canonical = False
        elif kind == "big":
            data = os.urandom(pq.CHUNK + 1); canonical = False
        if kind == "random":
            rec = os.urandom(rng.randint(1, 200)); canonical = False
        elif kind == "empty":
            rec = b""; canonical = False  # an early end-of-chunks marker
        else:
            rec = pq.seal_chunk(ka, kb, hh, idx, final, data)
        recs.append(rec)
        out += data
    body = b"".join(lp(r) for r in recs)
    terminator = lp(b"")
    if rng.random() < 0.05:
        terminator, canonical = b"", False
    digest_src = hashlib.sha3_512(body).digest()
    if rng.random() < 0.1:
        digest_src, canonical = os.urandom(64), False
    extra = b""
    if rng.random() < 0.05:
        extra, canonical = os.urandom(rng.randint(1, 10)), False
    return (b[:head] + body + terminator + sigs_for(c, pq.trailer_digest(hh, digest_src)) + extra,
            (out if canonical else None))


# ---------------------------------------------------------------- oracle

def attempt(c, data):
    path, out = os.path.join(c.work, "case.pqh"), os.path.join(c.work, "case.out")
    for p in (out, out + ".partial"):
        if os.path.lexists(p):
            os.remove(p)
    with open(path, "wb") as f:
        f.write(data)
    t = time.monotonic()
    try:
        pq.decrypt_to(path, out, c.b_sec, c.b_pub, c.a_pub, c.psk)
        result, detail = "accept", None
    except PQError as e:
        result, detail = "reject", str(e)
    except BaseException as e:  # noqa: BLE001 - anything but PQError is a finding
        if isinstance(e, KeyboardInterrupt):
            raise
        return "crash", traceback.format_exc(limit=6), time.monotonic() - t, None
    elapsed = time.monotonic() - t
    produced = None
    if result == "accept":
        with open(out, "rb") as f:
            produced = f.read()
    leftovers = [p for p in (out, out + ".partial") if os.path.lexists(p)]
    if result == "reject" and leftovers:
        return "leftover", f"rejected ({detail}) but left {leftovers}", elapsed, None
    if os.path.lexists(out + ".partial"):
        return "leftover", "left a .partial file", elapsed, None
    return result, detail, elapsed, produced


def run_case(c, seed, case):
    rng = random.Random(f"{seed}-{case}")
    name, base, plain = rng.choice(c.seeds)
    mode = rng.choices(["raw", "header", "stream"], [50, 25, 25])[0]
    expected = plain  # raw/header: the only acceptable output is the original
    if mode == "raw":
        data = mutate_raw(rng, c, base)
    elif mode == "header":
        data = mutate_header(rng, c, base)
    else:
        data, expected = mutate_stream(rng, c, base)
    result, detail, elapsed, produced = attempt(c, data)
    problem = None
    if result in ("crash", "leftover"):
        problem = detail
    elif elapsed > SLOW:
        problem = f"slow: {elapsed:.1f}s"
    elif result == "accept" and produced != expected:
        problem = "accepted with the wrong plaintext"
    elif mode == "stream" and expected is not None and result == "reject":
        problem = f"rejected a well-formed stream: {detail}"
    return mode, name, result, detail, problem, data


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--seed", type=int, default=int(time.time()))
    ap.add_argument("--case", type=int, help="replay a single case")
    ap.add_argument("--findings", default="fuzz-findings")
    ap.add_argument("--real-slh", action="store_true",
                    help="sign with the production SLH-DSA-SHA2-256s (~0.7 s per signature; slow)")
    a = ap.parse_args()

    pq.check_algs()
    if not a.real_slh:
        # The malicious-sender modes need fresh signatures for almost every case. The fuzzer's
        # throwaway identities use the fast 128f parameter set; parsing and verification take
        # exactly the same code paths, only the signature length differs.
        pq.OQS_SIGS["slhdsa"] = "SLH_DSA_PURE_SHA2_128F"
        pq.sig_len.cache_clear()
        print("using SLH-DSA-SHA2-128f for fuzz identities (--real-slh for the production set)")
    work = tempfile.mkdtemp(prefix="pqfuzz-")
    try:
        print(f"seed {a.seed}; setting up identities and seed files...")
        c = setup(work)
        if a.case is not None:
            mode, name, result, detail, problem, _ = run_case(c, a.seed, a.case)
            print(f"case {a.case}: {mode} on {name}: {result} ({detail})")
            print("FINDING: " + problem if problem else "ok")
            sys.exit(1 if problem else 0)

        stats, findings, kinds = {"accept": 0, "reject": 0}, 0, {}
        start = last = time.monotonic()
        case = 0
        while time.monotonic() - start < a.seconds:
            mode, name, result, detail, problem, data = run_case(c, a.seed, case)
            if result in stats:
                stats[result] += 1
            if result == "reject":
                key = detail.split(" (")[0].split(":")[0]
                kinds[key] = kinds.get(key, 0) + 1
            if problem:
                findings += 1
                os.makedirs(a.findings, exist_ok=True)
                stem = os.path.join(a.findings, f"seed{a.seed}-case{case}")
                with open(stem + ".pqh", "wb") as f:
                    f.write(data)
                with open(stem + ".txt", "w") as f:
                    f.write(f"mode={mode} seed_file={name}\nreplay: python3 fuzz_decrypt.py "
                            f"--seed {a.seed} --case {case}\n\n{problem}\n")
                print(f"FINDING case {case} ({mode} on {name}): {problem.strip().splitlines()[-1]}")
            case += 1
            if time.monotonic() - last > 15:
                last = time.monotonic()
                print(f"  {case} cases, {stats['accept']} accepted, {stats['reject']} rejected, "
                      f"{findings} findings")
        print(f"\n{case} cases in {time.monotonic() - start:.0f}s: {stats['accept']} accepted, "
              f"{stats['reject']} rejected, {findings} findings")
        print("rejection reasons:")
        for k, v in sorted(kinds.items(), key=lambda kv: -kv[1])[:15]:
            print(f"  {v:6d}  {k}")
        sys.exit(1 if findings else 0)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
