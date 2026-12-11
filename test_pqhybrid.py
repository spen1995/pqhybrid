# SPDX-License-Identifier: GPL-3.0-only
import hashlib, json, os, shutil, stat, struct, subprocess, sys, tempfile, warnings

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = [sys.executable, os.path.join(HERE, "pqhybrid.py")]
results = []
sys.path.insert(0, HERE)
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import pqhybrid as pq
CHUNK = pq.CHUNK
MAGIC_LEN = len(pq.MAGIC)


def run(args, pw, via_fd=False):
    env = dict(os.environ, PQH_PASSPHRASE=pw)
    if via_fd:
        del env["PQH_PASSPHRASE"]
        return subprocess.run(TOOL[:2] + ["--passphrase-fd", "0"] + args, capture_output=True,
                              text=True, env=env, input=pw + "\n")
    return subprocess.run(TOOL + args, capture_output=True, text=True, env=env)


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + (("  -> " + detail.strip()) if detail and not ok else ""))


def ok(name, r, extra=True):
    check(name, r.returncode == 0 and extra, r.stderr)


def rejects(name, r, expect, extra=True):
    """Must fail, and fail for the reason we expect - not just any crash."""
    check(name, r.returncode != 0 and expect in r.stderr and extra,
          f"rc={r.returncode} wanted {expect!r}, got: {r.stderr}")


d = tempfile.mkdtemp()
P = lambda *x: os.path.join(d, *x)
AL, BO = "alice-passphrase-1234", "bob-passphrase-56789"


def enc(f, o, psk=True, to="bob", sign=None, pw=AL, extra=()):
    sign = sign or P("alice", "identity.sec")
    return run(["encrypt", P(f), P(o), "--to", P(to, "identity.pub"), "--sign", sign]
               + (["--psk", P("psk.key")] if psk else []) + list(extra), pw)


def dec(f, o, psk=True, me="bob", sender="alice", pw=BO, pskfile="psk.key", extra=(), sender_pub=None):
    return run(["decrypt", P(f), P(o), "--secret", P(me, "identity.sec"),
                "--sender", sender_pub or P(sender, "identity.pub")]
               + (["--psk", P(pskfile)] if psk else []) + list(extra), pw)


def write(name, data):
    with open(P(name), "wb") as f:
        f.write(data)


def read(name):
    with open(P(name), "rb") as f:
        return f.read()


def layout(b):
    """v2 file -> (end of header+sigs, [(start, end) of each chunk record], start of the trailer)."""
    o = MAGIC_LEN
    for _ in range(1 + len(pq.SIG_KINDS)):
        (n,) = struct.unpack(">I", b[o:o + 4]); o += 4 + n
    head, chunks = o, []
    while True:
        (n,) = struct.unpack(">I", b[o:o + 4])
        if n == 0:
            return head, chunks, o + 4  # skip the empty end-of-chunks record
        chunks.append((o, o + 4 + n)); o += 4 + n


def open_as(who, pw, path):
    """What a holder of this identity can do: unlock the secret key, decapsulate a file's
    header and derive the file keys (exactly what decrypt does)."""
    sec = json.loads(pq.open_secret(read(path), pw.encode()))
    return sec


def file_keys(sec, b, psk):
    o = MAGIC_LEN
    (n,) = struct.unpack(">I", b[o:o + 4]); header = b[o + 4:o + 4 + n]
    header_hash = hashlib.sha3_512(b[:MAGIC_LEN] + header).digest()
    h = json.loads(header)
    shared = []
    for alg in pq.KEM_WANTED:
        with pq.kem_for(alg, pq.b64d(sec["kem"][alg])) as k:
            shared.append(k.decap_secret(pq.b64d(h["kem_ct"][alg])))
    xs = pq.X25519PrivateKey.from_private_bytes(pq.b64d(sec["x25519"]))
    shared.append(xs.exchange(pq.X25519PublicKey.from_public_bytes(pq.b64d(h["x25519_eph"]))))
    return pq.derive(shared, psk, pq.b64d(h["salt"]), header_hash), header_hash


# ---------------------------------------------------------------- identities

for who, pw in (("alice", AL), ("bob", BO)):
    ok(f"keygen {who}", run(["keygen", "--out", P(who)], pw))
rejects("keygen refuses short passphrase from env", run(["keygen", "--out", P("weak")], ""), "at least 12")
rejects("keygen refuses to overwrite identity", run(["keygen", "--out", P("alice")], AL), "already exists")
ok("genpsk", run(["genpsk", P("psk.key")], AL))
check("secret key and PSK are owner-only",
      all(stat.S_IMODE(os.stat(p).st_mode) == 0o600 for p in (P("alice", "identity.sec"), P("psk.key"))))

# ---------------------------------------------------------------- round trips

write("big.bin", os.urandom(2_500_000))
write("exact.bin", os.urandom(2 * CHUNK))  # exact multiple of the chunk size
write("empty.bin", b"")
write("tiny.txt", b"hello")

for name in ("big.bin", "exact.bin", "empty.bin", "tiny.txt"):
    ok(f"encrypt {name}", enc(name, name + ".pqh"))
    r = dec(name + ".pqh", name + ".out")
    ok(f"round trip {name}", r, os.path.exists(P(name + ".out")) and sha(P(name)) == sha(P(name + ".out")))

check("decrypted output is owner-only", stat.S_IMODE(os.stat(P("tiny.txt.out")).st_mode) == 0o600)
check("ciphertext hides plaintext", b"hello" not in read("tiny.txt.pqh"))
check("no .partial files left behind", not [f for f in os.listdir(d) if f.endswith(".partial")])

ok("encrypt without PSK", enc("tiny.txt", "nopsk.pqh", psk=False))
r = dec("nopsk.pqh", "nopsk.out", psk=False)
ok("round trip without PSK", r, os.path.exists(P("nopsk.out")) and sha(P("tiny.txt")) == sha(P("nopsk.out")))

# ---------------------------------------------------------------- tampering

blob = read("big.bin.pqh")
check("encrypt writes format v3", blob.startswith(b"PQHYB3\n"))
head, chunks, trailer = layout(blob)
check("big.bin.pqh has 3 chunks", len(chunks) == 3, str(len(chunks)))


def mutate(name, data):
    write(name, bytes(data))
    return dec(name, name + ".out")


def flipped(i):
    b = bytearray(blob); b[i] ^= 1; return b


r = mutate("t_data.pqh", flipped((chunks[1][0] + chunks[1][1]) // 2))
rejects("flipped bit in middle chunk rejected", r, "chunk 1 failed authentication",
        not os.path.exists(P("t_data.pqh.out")))
rejects("flipped bit in header rejected", mutate("t_head.pqh", flipped(200)), "ML-DSA-87 signature invalid")
rejects("flipped bit in last chunk rejected", mutate("t_tail.pqh", flipped(chunks[2][1] - 1)),
        "chunk 2 failed authentication")
r = mutate("t_trail.pqh", flipped(len(blob) - 1))
rejects("flipped bit in trailer signature rejected", r, "contents: Ed448 signature invalid",
        not os.path.exists(P("t_trail.pqh.out")))
rejects("truncated mid-chunk rejected", mutate("t_trunc.pqh", blob[:-1_200_000]), "file truncated")
rejects("cut at chunk boundary rejected", mutate("t_cut.pqh", blob[:chunks[2][0]]), "file truncated")
# the case the final-chunk flag exists for: drop the last chunk but keep a well-formed ending
rejects("last chunk removed, ending kept, rejected",
        mutate("t_drop.pqh", blob[:chunks[2][0]] + blob[chunks[2][1]:]), "chunk 1 failed authentication")
rejects("trailer removed rejected", mutate("t_notrail.pqh", blob[:trailer]), "file truncated")
rejects("data after trailer rejected", mutate("t_append.pqh", blob + b"\x00\x00\x00\x10" + os.urandom(16)),
        "unexpected data after the trailer")
c0, c1 = blob[slice(*chunks[0])], blob[slice(*chunks[1])]
rejects("swapped chunks rejected", mutate("t_swap.pqh", blob[:head] + c1 + c0 + blob[chunks[2][0]:]),
        "chunk 0 failed authentication")
tiny = read("tiny.txt.pqh")
rejects("header from another file rejected", mutate("t_splice.pqh", tiny[:layout(tiny)[0]] + blob[head:]),
        "chunk 0 failed authentication")

# The hole v2 closes: the recipient (bob) derives the file keys, writes new contents
# that pass chunk authentication, and keeps alice's signed header and her old trailer.
bob = open_as("bob", BO, P("bob", "identity.sec"))
(ka, kb), hh = file_keys(bob, blob, read("psk.key"))
fake = pq.lp(pq.seal_chunk(ka, kb, hh, 0, True, b"I, Alice, owe Bob $1,000,000"))
r = mutate("t_forge.pqh", blob[:head] + fake + pq.lp(b"") + blob[trailer:])
rejects("recipient-forged contents rejected (trailer)", r, "contents: ML-DSA-87 signature invalid",
        not os.path.exists(P("t_forge.pqh.out")))

# only format v3 is read; older files get a clear message
for magic in (b"PQHYB1\n", b"PQHYB2\n"):
    rejects(f"older format {magic[:6].decode()} refused", mutate("old.pqh", magic + blob[MAGIC_LEN:]),
            "only reads format v3")

# ---------------------------------------------------------------- wrong keys

rejects("missing PSK rejected", dec("big.bin.pqh", "w1.out", psk=False), "needs the PSK")
run(["genpsk", P("psk2.key")], AL)
r = dec("big.bin.pqh", "w2.out", pskfile="psk2.key")
rejects("wrong PSK rejected", r, "chunk 0 failed authentication", not os.path.exists(P("w2.out")))
rejects("wrong passphrase rejected", dec("big.bin.pqh", "w3.out", pw="wrong-passphrase-xx"), "wrong passphrase")
rejects("wrong recipient rejected", dec("big.bin.pqh", "w4.out", me="alice", pw=AL), "not encrypted for this identity")

write("w5.out.partial", b"keep me")  # an unrelated file that happens to have the temp name
r = dec("big.bin.pqh", "w5.out", sender="bob")
rejects("wrong sender key rejected", r, "ML-DSA-87 signature invalid")
check("failed decrypt leaves an existing .partial alone",
      os.path.exists(P("w5.out.partial")) and read("w5.out.partial") == b"keep me")

# ---------------------------------------------------------------- temp file safety

# default mode: output is written to an unnamed O_TMPFILE, so planted names don't matter
write("victim.txt", b"victim")
os.symlink(P("victim.txt"), P("sym.out.partial"))
r = dec("big.bin.pqh", "sym.out")
ok("planted .partial symlink is ignored and untouched", r,
   read("victim.txt") == b"victim" and os.path.islink(P("sym.out.partial")) and sha(P("sym.out")) == sha(P("big.bin")))

# existing outputs are never replaced without --force
write("exists.out", b"precious")
rejects("existing output refused", dec("tiny.txt.pqh", "exists.out"), "already exists; use --force",
        read("exists.out") == b"precious")
r = dec("tiny.txt.pqh", "exists.out", extra=["--force"])
ok("--force replaces an existing output", r, read("exists.out") == b"hello")
check("replaced output is owner-only", stat.S_IMODE(os.stat(P("exists.out")).st_mode) == 0o600)
rejects("existing encrypt output refused", enc("tiny.txt", "tiny.txt.pqh"), "already exists; use --force")

# output path that is itself a symlink: refused; with --force the link is replaced, never written through
os.symlink(P("victim.txt"), P("link.out"))
rejects("symlinked output refused", dec("tiny.txt.pqh", "link.out"), "already exists",
        read("victim.txt") == b"victim" and os.path.islink(P("link.out")))
r = dec("tiny.txt.pqh", "link.out", extra=["--force"])
ok("--force replaces a symlinked output, never writing through it", r,
   read("victim.txt") == b"victim" and not os.path.islink(P("link.out")) and read("link.out") == b"hello")

# an output filesystem without O_TMPFILE is refused, not handled with a weaker method
nosupport = ("import errno, os, sys, pqhybrid as pq\n"
             "real = os.open\n"
             "def fake(path, flags, *a, **k):\n"
             "    if flags & os.O_TMPFILE == os.O_TMPFILE: raise OSError(errno.EOPNOTSUPP, 'Operation not supported')\n"
             "    return real(path, flags, *a, **k)\n"
             "pq.os.open = fake\n"
             "sys.argv = ['pqhybrid'] + sys.argv[1:]\n"
             "pq.main()\n")
r = subprocess.run([sys.executable, "-c", nosupport, "decrypt", P("tiny.txt.pqh"), P("ns.out"), "--secret",
                    P("bob", "identity.sec"), "--sender", P("alice", "identity.pub"), "--psk", P("psk.key")],
                   capture_output=True, text=True, cwd=HERE, env=dict(os.environ, PQH_PASSPHRASE=BO))
rejects("filesystem without O_TMPFILE refused", r, "does not support unnamed temporary files",
        not os.path.exists(P("ns.out")) and not os.path.exists(P("ns.out.partial")))

# a racing writer creates the output just before pqhybrid names its file: refused, theirs kept
racer = ("import os, sys, pqhybrid as pq\n"
         "real, mode, outdir = os.link, sys.argv[1], os.path.dirname(sys.argv[4])\n"
         "def link(src, dst, *a, **k):\n"
         "    if mode == 'race':\n"
         "        open(os.path.join(outdir, dst), 'wb').write(b'their file')\n"
         "    return real(src, dst, *a, **k)\n"
         "def replace(*a, **k):\n"
         "    raise OSError(5, 'Input/output error')\n"
         "pq.os.link = link\n"
         "if mode == 'replace-fails': pq.os.replace = replace\n"
         "sys.argv = ['pqhybrid'] + sys.argv[2:]\n"
         "pq.main()\n")
def dec_hooked(mode, out, extra=()):
    return subprocess.run([sys.executable, "-c", racer, mode, "decrypt", P("tiny.txt.pqh"), P(out), "--secret",
                           P("bob", "identity.sec"), "--sender", P("alice", "identity.pub"), "--psk", P("psk.key")]
                          + list(extra), capture_output=True, text=True, cwd=HERE, env=dict(os.environ, PQH_PASSPHRASE=BO))
r = dec_hooked("race", "raced.out")
rejects("output created by a racing writer is not overwritten", r, "created by something else",
        read("raced.out") == b"their file")
write("rf.out", b"previous")
r = dec_hooked("replace-fails", "rf.out", ["--force"])
rejects("--force with a failing rename: old output kept, hidden copy removed", r, "Input/output error",
        read("rf.out") == b"previous" and not [f for f in os.listdir(d) if f.startswith(".rf.out.")])

# ---------------------------------------------------------------- key file paths

shutil.copytree(P("alice"), P("my.secure"))  # ".sec" inside a directory name
ok("'.sec' in a directory name works", enc("tiny.txt", "dir.pqh", sign=P("my.secure", "identity.sec")))

shutil.copy(P("alice", "identity.sec"), P("alice.key"))
rejects("secret not ending in .sec needs --pub", enc("tiny.txt", "k1.pqh", sign=P("alice.key")),
        "does not end in .sec")
ok("--pub supplies the public key", enc("tiny.txt", "k2.pqh", sign=P("alice.key"),
                                        extra=["--pub", P("alice", "identity.pub")]))
rejects("public key that doesn't match the secret refused",
        enc("tiny.txt", "k3.pqh", sign=P("alice.key"), extra=["--pub", P("bob", "identity.pub")]),
        "does not match the secret key")
def fake_pub(name, replace):
    pub = json.load(open(P("alice", "identity.pub")))
    other = json.load(open(P("bob", "identity.pub")))
    for path in replace:
        if path in ("mldsa", "slhdsa"):
            pub[path] = other[path]
        else:
            pub["kem"][path] = other["kem"][path]
    pub["fingerprint"] = pq.fingerprint(pub)  # a self-consistent file, as an attacker would make
    with open(P(name), "w") as f:
        json.dump(pub, f)
    return P(name)


for label, parts, expect in (("ML-DSA key", ["mldsa"], "(ML-DSA-87)"),
                             ("HQC key", ["HQC-5"], "(HQC-5)"),
                             ("McEliece key", ["Classic-McEliece-6688128"], "(Classic-McEliece-6688128)"),
                             ("SLH-DSA key", ["slhdsa"], "(SLH-DSA-SHA2-256s)")):
    r = enc("tiny.txt", "mm.pqh", sign=P("alice.key"), extra=["--pub", fake_pub("fake.pub", parts)])
    rejects(f"public file with someone else's {label} refused", r, expect)

# ---------------------------------------------------------------- passphrase sources

r = run(["decrypt", P("tiny.txt.pqh"), P("fd.out"), "--secret", P("bob", "identity.sec"),
         "--sender", P("alice", "identity.pub"), "--psk", P("psk.key")], BO, via_fd=True)
ok("--passphrase-fd works", r, read("fd.out") == b"hello" and "PQH_PASSPHRASE" not in r.stderr)
check("PQH_PASSPHRASE use prints a warning", "PQH_PASSPHRASE is readable" in dec("tiny.txt.pqh", "env.out").stderr)
rejects("short passphrase via fd refused", run(["keygen", "--out", P("weakfd")], "short", via_fd=True), "at least 12")

# ---------------------------------------------------------------- damaged key files

write("garbage.pub", b"{not json")
rejects("garbage public key file", dec("tiny.txt.pqh", "g1.out", sender_pub=P("garbage.pub")),
        "not a valid pqhybrid public key file")
os.makedirs(P("damaged"))
write("damaged/identity.sec", pq.seal_secret(b"[1, 2", BO.encode()))
shutil.copy(P("bob", "identity.pub"), P("damaged", "identity.pub"))
rejects("damaged secret key file", dec("tiny.txt.pqh", "g2.out", me="damaged"), "secret key file is damaged")

# ---------------------------------------------------------------- unexpected errors are reported as bugs

r = subprocess.run([sys.executable, "-c", "import sys, pqhybrid; pqhybrid.cmd_genpsk = lambda a: 1 / 0; "
                    "sys.argv = ['pqhybrid', 'genpsk', 'x']; pqhybrid.main()"],
                   capture_output=True, text=True, cwd=HERE)
check("unexpected exception reported as internal error with traceback",
      r.returncode != 0 and "internal error" in r.stderr and "ZeroDivisionError" in r.stderr, r.stderr)

# ---------------------------------------------------------------- liboqs self-test (other versions)

probe = ("import os, sys, pqhybrid as pq\n"
         "pq.LIBOQS_VERSION = '0.0.0'  # pretend the loaded liboqs is not the pinned one\n"
         "if sys.argv[1] == 'tampered':\n"
         "    import pqkat; pqkat.EXPECTED['HQC-5'] = ('0' * 64, '0' * 64)\n"
         "try:\n"
         "    pq.check_algs(); print('ACCEPTED')\n"
         "except pq.PQError as e:\n"
         "    print('REFUSED', e)\n")
cache = P("cache")
for mode, want in (("genuine", "ACCEPTED"), ("tampered", "REFUSED")):
    r = subprocess.run([sys.executable, "-c", probe, mode], capture_output=True, text=True, cwd=HERE,
                       env=dict(os.environ, XDG_CACHE_HOME=cache if mode == "genuine" else P("cache2")))
    check(f"self-test {'accepts matching' if mode == 'genuine' else 'refuses differing'} liboqs output",
          want in r.stdout and (mode == "genuine" or "HQC-5" in r.stdout), r.stdout + r.stderr)
check("self-test result cached per library build",
      os.path.isdir(os.path.join(cache, "pqhybrid")) and len(os.listdir(os.path.join(cache, "pqhybrid"))) == 1)

# ---------------------------------------------------------------- error paths found by coverage

rejects("PSK supplied for a file made without one", dec("nopsk.pqh", "e1.out"), "file was made without a PSK")
write("short.psk", os.urandom(31))
rejects("PSK file of the wrong size", dec("tiny.txt.pqh", "e2.out", pskfile="short.psk"), "exactly 32 bytes")
r = run(["decrypt", P("tiny.txt.pqh"), P("e3.out"), "--secret", P("bob", "identity.pub"),
         "--pub", P("bob", "identity.pub"), "--sender", P("alice", "identity.pub"), "--psk", P("psk.key")], BO)
rejects("public key passed as secret key", r, "not a pqhybrid secret key file")

tampered = json.load(open(P("alice", "identity.pub")))
raw = bytearray(pq.b64d(tampered["x25519"])); raw[0] ^= 1; tampered["x25519"] = pq.b64e(bytes(raw))
with open(P("tampered.pub"), "w") as f:
    json.dump(tampered, f)  # stored fingerprint left as it was
rejects("public key edited without its fingerprint", dec("tiny.txt.pqh", "e4.out", sender_pub=P("tampered.pub")),
        "fingerprint does not match contents")
write("nokem.pub", b'{"x25519": "AAAA"}')
rejects("public key file missing fields", dec("tiny.txt.pqh", "e5.out", sender_pub=P("nokem.pub")),
        "not a valid pqhybrid public key file")

def bob_variant(name, edit):
    s = open_as("bob", BO, P("bob", "identity.sec")); p = json.load(open(P("bob", "identity.pub")))
    edit(s, p)
    try:
        p["fingerprint"] = pq.fingerprint(p)
    except KeyError:
        pass  # deliberately incomplete public key
    os.makedirs(P(name))
    write(f"{name}/identity.sec", pq.seal_secret(json.dumps(s).encode(), BO.encode()))
    with open(P(name, "identity.pub"), "w") as f:
        json.dump(p, f)

bob_variant("nokems", lambda s, p: s.pop("kem"))
rejects("secret key file missing fields", dec("tiny.txt.pqh", "e6.out", me="nokems"), "secret key file is damaged")
bob_variant("badx", lambda s, p: s.update(x25519=pq.b64e(b"\0" * 7)))
rejects("secret key with a malformed key", dec("tiny.txt.pqh", "e7.out", me="badx"),
        "key files are damaged or do not match")
bob_variant("noslh", lambda s, p: p.pop("slhdsa"))
rejects("public key without an SLH-DSA key refused", dec("tiny.txt.pqh", "e8.out", me="noslh"),
        "not a valid pqhybrid public key file")

# a validly signed header that claims a different sender
alice_sec = open_as("alice", AL, P("alice", "identity.sec"))
b = read("tiny.txt.pqh")
_, _, trailer_at = layout(b)
o = MAGIC_LEN; (n,) = struct.unpack(">I", b[o:o + 4]); h = json.loads(b[o + 4:o + 4 + n])
h["sender"] = json.load(open(P("bob", "identity.pub")))["fingerprint"]
hdr = json.dumps(h, sort_keys=True, separators=(",", ":")).encode()
hh = hashlib.sha3_512(pq.MAGIC + hdr).digest()
write("wrongsender.pqh", pq.MAGIC + pq.lp(hdr) + b"".join(pq.lp(s) for s in pq.sign_all(alice_sec, hh)))
rejects("signed header naming a different sender", dec("wrongsender.pqh", "e9.out"),
        "sender fingerprint does not match")

env = dict(os.environ, PQH_PASSPHRASE=BO, PQH_MCELIECE="bogus")
r = subprocess.run(TOOL + ["decrypt", P("tiny.txt.pqh"), P("e10.out"), "--secret", P("bob", "identity.sec"),
                           "--sender", P("alice", "identity.pub"), "--psk", P("psk.key")],
                   capture_output=True, text=True, env=env)
rejects("invalid PQH_MCELIECE value", r, "must be auto, libmceliece or liboqs")

r = subprocess.run(TOOL[:2] + ["--passphrase-fd", "9", "keygen", "--out", P("fd9")], capture_output=True, text=True,
                   env={k: v for k, v in os.environ.items() if k != "PQH_PASSPHRASE"})
rejects("unreadable passphrase fd", r, "cannot read passphrase from fd 9")
r = subprocess.run(TOOL[:2] + ["--passphrase-fd", "0", "decrypt", P("tiny.txt.pqh"), P("e11.out"),
                               "--secret", P("bob", "identity.sec"), "--sender", P("alice", "identity.pub"),
                               "--psk", P("psk.key")], capture_output=True, text=True, input=BO,
                   env={k: v for k, v in os.environ.items() if k != "PQH_PASSPHRASE"})
ok("passphrase on fd without a trailing newline", r, read("e11.out") == b"hello")

# a failure part-way through encryption leaves nothing behind
harness = ("import sys, pqhybrid as pq\n"
           "real, calls = pq.seal_chunk, []\n"
           "def flaky(*a):\n"
           "    calls.append(1)\n"
           "    if len(calls) == 2: raise pq.PQError('simulated disk failure')\n"
           "    return real(*a)\n"
           "pq.seal_chunk = flaky\n"
           "sys.argv = ['pqhybrid'] + sys.argv[1:]\n"
           "pq.main()\n")
r = subprocess.run([sys.executable, "-c", harness, "encrypt", P("big.bin"), P("half.pqh"), "--to",
                    P("bob", "identity.pub"), "--sign", P("alice", "identity.sec"), "--psk", P("psk.key")],
                   capture_output=True, text=True, cwd=HERE, env=dict(os.environ, PQH_PASSPHRASE=AL))
rejects("encryption failing part-way leaves no files", r, "simulated disk failure",
        not os.path.exists(P("half.pqh")) and not os.path.exists(P("half.pqh.partial")))

# the self-test runs once per library build, then the cached result is used
r = subprocess.run([sys.executable, "-c", probe, "genuine"], capture_output=True, text=True, cwd=HERE,
                   env=dict(os.environ, XDG_CACHE_HOME=cache))
check("self-test not repeated once cached", "ACCEPTED" in r.stdout and "self-test" not in r.stderr,
      r.stdout + r.stderr)

r = run(["--version"], AL)
check("--version reports the release", r.returncode == 0 and pq.__version__ in r.stdout, r.stdout + r.stderr)
rejects("missing file gives a clean error", dec("nope.pqh", "nope.out"), "No such file")

leftovers = [f for f in os.listdir(d) if f.endswith(".tmp")
             or (f.endswith(".partial") and f != "w5.out.partial" and not os.path.islink(P(f)))]
check("no temporary files left anywhere after the whole run", not leftovers, str(leftovers))

print(f"\n{sum(results)}/{len(results)} passed")
shutil.rmtree(d, ignore_errors=True)
sys.exit(0 if all(results) else 1)
