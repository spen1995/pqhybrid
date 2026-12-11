# SPDX-License-Identifier: GPL-3.0-only
"""Stress tests for pqhybrid. Complements test_pqhybrid.py (behaviour) and
fuzz_decrypt.py (malformed input) with load, scale and failure-injection checks.

Sections (run all, or name some):
  sizes      round trips at every chunk boundary and at random sizes
  large      one big file through the CLI: throughput, peak memory, byte-exact
  many       many files in one process: memory must not grow
  parallel   concurrent encrypt/decrypt processes; racing writers on one output
  crash      SIGKILL mid-encrypt / mid-decrypt: what is left on disk
  diskfull   writes fail part-way (file size limit): clean error, nothing left
  malformed  worst-case rejection time for hostile files

    python3 stress_test.py                     # everything, 1 GiB large file
    python3 stress_test.py large --gib 4
    python3 stress_test.py parallel crash
"""
import argparse
import hashlib
import json
import os
import random
import resource
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import pqhybrid as pq

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = [sys.executable, os.path.join(HERE, "pqhybrid.py")]
PW_A, PW_B = "stress-alice-passphrase", "stress-bob-passphrase"
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  -> {detail}" if detail and not ok else ""), flush=True)


def info(msg):
    print("     " + msg, flush=True)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 22), b""):
            h.update(block)
    return h.hexdigest()


def write_random(path, size):
    with open(path, "wb") as f:
        left = size
        while left:
            n = min(left, 1 << 24)
            f.write(os.urandom(n))
            left -= n


def rss_mib():
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 2**20


class Env:
    """Two identities on disk (for the CLI) and in memory (for in-process runs)."""

    def __init__(self, work):
        self.work = work
        self.a_pub, self.a_sec = pq.generate_identity()
        self.b_pub, self.b_sec = pq.generate_identity()
        for who, pub, sec, pw in (("alice", self.a_pub, self.a_sec, PW_A), ("bob", self.b_pub, self.b_sec, PW_B)):
            os.makedirs(self.p(who))
            with pq.create_private(self.p(who, "identity.sec")) as f:
                f.write(pq.seal_secret(json.dumps(sec).encode(), pw.encode()))
            with open(self.p(who, "identity.pub"), "w") as f:
                json.dump(pub, f)
        self.psk = os.urandom(32)
        with pq.create_private(self.p("psk.key")) as f:
            f.write(self.psk)

    def p(self, *x):
        return os.path.join(self.work, *x)

    def enc_args(self, src, dst):
        return ["encrypt", src, dst, "--to", self.p("bob", "identity.pub"),
                "--sign", self.p("alice", "identity.sec"), "--psk", self.p("psk.key")]

    def dec_args(self, src, dst):
        return ["decrypt", src, dst, "--secret", self.p("bob", "identity.sec"),
                "--sender", self.p("alice", "identity.pub"), "--psk", self.p("psk.key")]

    def popen(self, args, pw, prefix=None, **kw):
        """CLI run with the passphrase on fd 0 (no environment variable)."""
        env = {k: v for k, v in os.environ.items() if k != "PQH_PASSPHRASE"}
        p = subprocess.Popen((prefix or TOOL[:2]) + ["--passphrase-fd", "0"] + args, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, **kw)
        p.stdin.write((pw + "\n").encode())
        p.stdin.close()
        return p

    def run(self, args, pw, **kw):
        """Returns (returncode, stderr, seconds, peak RSS MiB) for a CLI run."""
        t = time.monotonic()
        p = self.popen(args, pw, **kw)
        _, status, usage = os.wait4(p.pid, 0)
        elapsed = time.monotonic() - t
        p.returncode = os.waitstatus_to_exitcode(status)
        err = p.stderr.read().decode()
        p.stdout.close(); p.stderr.close()
        return p.returncode, err, elapsed, usage.ru_maxrss / 1024

    # in-process (keys already unlocked: no Argon2 per call)
    def enc(self, src, dst):
        return pq.encrypt_to(src, dst, self.b_pub, self.a_sec, self.a_pub, self.psk)

    def dec(self, src, dst):
        return pq.decrypt_to(src, dst, self.b_sec, self.b_pub, self.a_pub, self.psk)


# ---------------------------------------------------------------- sections

def s_sizes(e, a):
    C = pq.CHUNK
    sizes = [0, 1, 2, 67, 68, C - 1, C, C + 1, 2 * C - 1, 2 * C, 2 * C + 1, 3 * C]
    rng = random.Random(a.seed)
    sizes += [rng.randint(0, 5 * C) for _ in range(8)]
    bad = []
    for n in sizes:
        src, ct, out = e.p(f"s{n}"), e.p(f"s{n}.pqh"), e.p(f"s{n}.out")
        write_random(src, n)
        chunks = e.enc(src, ct)
        got = e.dec(ct, out)
        want = max(1, -(-n // C))  # an empty file is still one (empty) chunk
        if chunks != want or got != want or sha_file(src) != sha_file(out):
            bad.append(n)
        for f in (src, ct, out):
            os.remove(f)
    check(f"round trip at {len(sizes)} sizes (every chunk boundary +-1, random up to 5 MiB)", not bad,
          f"failed sizes: {bad}")


def s_large(e, a):
    size = int(a.gib * 2**30)
    src, ct, out = e.p("large.bin"), e.p("large.pqh"), e.p("large.out")
    info(f"writing {a.gib:g} GiB of random data...")
    write_random(src, size)
    want = sha_file(src)
    rc, err, t_enc, rss_enc = e.run(e.enc_args(src, ct), PW_A)
    check(f"encrypt {a.gib:g} GiB", rc == 0, err.strip()[-300:])
    rc2, err2, t_dec, rss_dec = e.run(e.dec_args(ct, out), PW_B)
    ok = rc2 == 0 and sha_file(out) == want
    check(f"decrypt {a.gib:g} GiB byte-exact", ok, err2.strip()[-300:])
    overhead = os.path.getsize(ct) - size
    info(f"encrypt {t_enc:6.1f} s ({size / 2**20 / t_enc:6.1f} MiB/s), peak RSS {rss_enc:6.0f} MiB")
    info(f"decrypt {t_dec:6.1f} s ({size / 2**20 / t_dec:6.1f} MiB/s), peak RSS {rss_dec:6.0f} MiB")
    info(f"ciphertext overhead {overhead:,} bytes ({overhead / size * 100:.4f}%)")
    # memory must not depend on file size: compare with a small file
    small, sct, sout = e.p("small.bin"), e.p("small.pqh"), e.p("small.out")
    write_random(small, 1 << 20)
    _, _, _, rss_small_enc = e.run(e.enc_args(small, sct), PW_A)
    _, _, _, rss_small_dec = e.run(e.dec_args(sct, sout), PW_B)
    info(f"same operations on 1 MiB: peak RSS {rss_small_enc:.0f} / {rss_small_dec:.0f} MiB")
    check("peak memory independent of file size (within 64 MiB)",
          rss_enc - rss_small_enc < 64 and rss_dec - rss_small_dec < 64,
          f"enc {rss_small_enc:.0f}->{rss_enc:.0f}, dec {rss_small_dec:.0f}->{rss_dec:.0f}")
    for f in (src, ct, out, small, sct, sout):
        os.remove(f)


def s_many(e, a):
    rng = random.Random(a.seed + 1)
    src, ct, out = e.p("m.bin"), e.p("m.pqh"), e.p("m.out")
    samples, bad = [], 0
    for i in range(a.files):
        write_random(src, rng.randint(0, 200_000))
        e.enc(src, ct)
        e.dec(ct, out)
        bad += sha_file(src) != sha_file(out)
        for f in (ct, out):
            os.remove(f)
        if i % 10 == 0:
            samples.append(rss_mib())
    check(f"{a.files} files encrypted and decrypted in one process", bad == 0, f"{bad} mismatches")
    growth = samples[-1] - samples[1] if len(samples) > 2 else 0
    info(f"process RSS: {samples[1]:.0f} MiB after 10 files, {samples[-1]:.0f} MiB at the end")
    check("no memory growth across files (< 16 MiB)", growth < 16, f"grew {growth:.1f} MiB")


def s_parallel(e, a):
    n = a.procs
    srcs = [e.p(f"par{i}.bin") for i in range(n)]
    for s in srcs:
        write_random(s, 20 * 2**20)
    t = time.monotonic()
    procs = [e.popen(e.enc_args(s, s + ".pqh"), PW_A) for s in srcs]
    codes = [p.wait() for p in procs]
    info(f"{n} concurrent encrypts of 20 MiB: {time.monotonic() - t:.1f} s")
    procs = [e.popen(e.dec_args(s + ".pqh", s + ".out"), PW_B) for s in srcs]
    codes += [p.wait() for p in procs]
    for p in procs:
        p.stdout.close(); p.stderr.close()
    same = all(sha_file(s) == sha_file(s + ".out") for s in srcs if os.path.exists(s + ".out"))
    check(f"{n} concurrent encrypts + {n} concurrent decrypts", all(c == 0 for c in codes) and same,
          f"exit codes {codes}")

    # racing writers on the same output: never a corrupt result, never leftovers.
    # Without --force exactly one wins (the other is refused); with --force both
    # finish and the output is whichever was renamed last.
    src = srcs[0]
    race_out = e.p("race.pqh")
    for force in (False, True):
        problems, refused = [], 0
        for i in range(a.races):
            if os.path.lexists(race_out):
                os.remove(race_out)
            extra = ["--force"] if force else []
            p1 = e.popen(e.enc_args(src, race_out) + extra, PW_A)
            time.sleep(random.Random(i).uniform(0, 0.8))
            p2 = e.popen(e.enc_args(src, race_out) + extra, PW_A)
            r1, r2 = p1.wait(), p2.wait()
            err = p1.stderr.read().decode() + p2.stderr.read().decode()
            for p in (p1, p2):
                p.stdout.close(); p.stderr.close()
            if force and not (r1 == 0 and r2 == 0):
                problems.append(f"race {i}: exit {r1}/{r2}: {err.strip()[-200:]}")
            if not force:
                if (r1 == 0) == (r2 == 0) or "already exists" not in err and "created by something else" not in err:
                    problems.append(f"race {i}: exit {r1}/{r2}: {err.strip()[-200:]}")
                refused += 1
            junk = [f for f in os.listdir(e.work) if f.endswith(".tmp") or f.endswith(".partial")]
            if junk:
                problems.append(f"race {i}: leftovers {junk}")
            try:
                e.dec(race_out, e.p("race.out"))
                if sha_file(e.p("race.out")) != sha_file(src):
                    problems.append(f"race {i}: wrong plaintext")
                os.remove(e.p("race.out"))
            except pq.PQError as ex:
                problems.append(f"race {i}: result does not decrypt: {ex}")
        mode = "with --force: both writers finish" if force else "without --force: exactly one writer wins"
        check(f"{a.races} racing-writer rounds {mode}; output always valid, no leftovers",
              not problems, "; ".join(problems[:3]))


KILL_AT = """
import os, signal, sys
import pqhybrid as pq
target, nth, calls = sys.argv[1], int(sys.argv[2]), [0]
real = getattr(os, target)
def hook(*a, **k):
    calls[0] += 1
    if calls[0] == nth:
        os.kill(os.getpid(), signal.SIGKILL)
    return real(*a, **k)
setattr(pq.os, target, hook)
sys.argv = ["pqhybrid"] + sys.argv[3:]
pq.main()
"""


def s_crash(e, a):
    findings = []
    listing = lambda: set(os.listdir(e.work))

    def written(pid):
        try:
            with open(f"/proc/{pid}/io") as f:
                return int(next(l for l in f if l.startswith("wchar")).split()[1])
        except (OSError, StopIteration):
            return 0

    def kill_midway(args, pw):
        p = e.popen(args, pw)
        t = time.monotonic()
        while time.monotonic() - t < 120 and written(p.pid) < 100 * 2**20:
            time.sleep(0.02)
        p.send_signal(signal.SIGKILL)
        p.wait()
        p.stdout.close(); p.stderr.close()

    src, ct, out = e.p("crash.bin"), e.p("crash.pqh"), e.p("crash.out")
    write_random(src, 1 << 30)
    before = listing()
    kill_midway(e.enc_args(src, ct), PW_A)
    new = listing() - before
    check("SIGKILL while encrypting (100+ MiB written): nothing left on disk", not new, str(new))
    e.enc(src, ct)
    before = listing()
    kill_midway(e.dec_args(ct, out), PW_B)
    new = listing() - before
    check("SIGKILL while decrypting (100+ MiB of plaintext written): nothing left on disk", not new, str(new))
    os.remove(src)

    # kill at each step of publication (small file, decrypt)
    small, sct = e.p("pub.bin"), e.p("pub.pqh")
    write_random(small, 3 * 2**20 + 5)
    e.enc(small, sct)
    want = sha_file(small)
    prefix = [sys.executable, "-c", KILL_AT]

    def killed_at(target, nth, out_name, force=False):
        out_path = e.p(out_name)
        before = listing()
        p = e.popen(e.dec_args(sct, out_path) + (["--force"] if force else []), PW_B, prefix=prefix + [target, str(nth)])
        p.wait()
        p.stdout.close(); p.stderr.close()
        return p.returncode, out_path, listing() - before

    rc, path, new = killed_at("link", 1, "k1.out")
    check("killed after fsync, before the output is named: nothing on disk", rc == -9 and not new, f"rc {rc}, {new}")

    rc, path, new = killed_at("fsync", 2, "k2.out")
    check("killed after the output is named, before the directory fsync: complete, verified output",
          rc == -9 and new == {"k2.out"} and sha_file(path) == want, f"rc {rc}, {new}")

    with open(e.p("k3.out"), "wb") as f:
        f.write(b"previous contents")
    rc, path, new = killed_at("replace", 1, "k3.out", force=True)
    hidden = [n for n in new if n.endswith(".tmp")]
    with open(path, "rb") as f:
        kept_old = f.read() == b"previous contents"
    full = len(hidden) == 1 and sha_file(e.p(hidden[0])) == want
    check("--force, killed between hidden name and rename: old output intact, leftover is the complete "
          "verified file", rc == -9 and kept_old and full, f"rc {rc}, {new}")
    if hidden:
        info(f"(expected, documented) leftover {hidden[0]}: fully verified, owner-only "
             f"{oct(os.stat(e.p(hidden[0])).st_mode & 0o777)}")
        os.remove(e.p(hidden[0]))
    for f in (small, sct, ct, e.p("k2.out"), e.p("k3.out")):
        if os.path.lexists(f):
            os.remove(f)
    return findings


def s_diskfull(e, a):
    src = e.p("df.bin")
    write_random(src, 40 * 2**20)

    def limited(limit):
        def setup():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # get EFBIG instead of being killed
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        return setup

    ct = e.p("df.pqh")
    rc, err, _, _ = e.run(e.enc_args(src, ct), PW_A, preexec_fn=limited(10 * 2**20))
    check("encrypt hits a write failure part-way: clean error",
          rc != 0 and "File too large" in err and "Traceback" not in err, err.strip()[-200:])
    check("  ... and leaves no output or .partial", not os.path.exists(ct) and not os.path.exists(ct + ".partial"))
    e.enc(src, ct)
    out = e.p("df.out")
    rc, err, _, _ = e.run(e.dec_args(ct, out), PW_B, preexec_fn=limited(10 * 2**20))
    check("decrypt hits a write failure part-way: clean error",
          rc != 0 and "File too large" in err and "Traceback" not in err, err.strip()[-200:])
    check("  ... and leaves no plaintext behind",
          not os.path.exists(out) and not os.path.exists(out + ".partial"))
    for f in (src, ct):
        os.remove(f)


def s_malformed(e, a):
    """Hostile files must be rejected quickly; nothing may take long or use much memory."""
    src, ct = e.p("mf.bin"), e.p("mf.pqh")
    write_random(src, 3 * pq.CHUNK)
    e.enc(src, ct)
    with open(ct, "rb") as f:
        good = f.read()
    m = len(pq.MAGIC)
    cases = {
        "max-size header of garbage": pq.MAGIC + struct.pack(">I", pq.MAX_HEADER) + os.urandom(pq.MAX_HEADER),
        "header length 4 GiB": pq.MAGIC + b"\xff\xff\xff\xff" + os.urandom(100),
        "chunk length 4 GiB": None,
        "valid header, 3 GiB of junk after it": None,
        "10,000 tiny chunk records": None,
    }
    head_end = m
    for _ in range(1 + len(pq.SIG_KINDS)):
        (n,) = struct.unpack(">I", good[head_end:head_end + 4]); head_end += 4 + n
    cases["chunk length 4 GiB"] = good[:head_end] + b"\xff\xff\xff\xff" + os.urandom(64)
    cases["10,000 tiny chunk records"] = good[:head_end] + (struct.pack(">I", 68) + bytes(68)) * 10000
    worst = 0
    for name, data in cases.items():
        path = e.p("hostile.pqh")
        if data is None:  # stream a large file without holding it in memory
            with open(path, "wb") as f:
                f.write(good[:head_end])
                for _ in range(3 * 1024):
                    f.write(os.urandom(1 << 20))
        else:
            with open(path, "wb") as f:
                f.write(data)
        before = rss_mib()
        t = time.monotonic()
        try:
            e.dec(path, e.p("hostile.out"))
            result = "ACCEPTED"
        except pq.PQError as ex:
            result = str(ex)
        dt = time.monotonic() - t
        worst = max(worst, dt)
        info(f"{name:38s} {dt * 1000:8.1f} ms  rss +{rss_mib() - before:5.1f} MiB  {result[:60]}")
        check(f"hostile: {name} rejected", result != "ACCEPTED" and not os.path.exists(e.p("hostile.out")))
        os.remove(path)
    check("every hostile file rejected within 2 s", worst < 2, f"worst {worst:.2f} s")
    for f in (src, ct):
        os.remove(f)


SECTIONS = {"sizes": s_sizes, "large": s_large, "many": s_many, "parallel": s_parallel,
            "crash": s_crash, "diskfull": s_diskfull, "malformed": s_malformed}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sections", nargs="*", choices=list(SECTIONS), default=[])
    ap.add_argument("--gib", type=float, default=1.0, help="size of the large file (default 1)")
    ap.add_argument("--files", type=int, default=60, help="files for the 'many' section")
    ap.add_argument("--procs", type=int, default=4, help="concurrent processes for 'parallel'")
    ap.add_argument("--races", type=int, default=10, help="racing-writer rounds for 'parallel'")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--dir", help="work directory (default: a new temp dir; needs ~3x --gib free)")
    a = ap.parse_args()
    pq.check_algs()
    work = tempfile.mkdtemp(prefix="pqstress-", dir=a.dir)
    findings = []
    try:
        e = Env(work)
        for name in a.sections or list(SECTIONS):
            print(f"\n== {name}", flush=True)
            t = time.monotonic()
            findings += SECTIONS[name](e, a) or []
            info(f"({time.monotonic() - t:.0f} s)")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} checks passed, {len(findings)} finding(s)")
    for f in findings:
        print("  FINDING:", f)
    sys.exit(0 if all(results) and not findings else 1)


if __name__ == "__main__":
    main()
