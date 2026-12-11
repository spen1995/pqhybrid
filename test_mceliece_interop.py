# SPDX-License-Identifier: GPL-3.0-only
"""Cross-check Classic McEliece 6688128: liboqs 0.17.0 vs libmceliece.

Passing means the two backends are interchangeable: identities and files made
with one decrypt with the other, so pqhybrid can move McEliece off liboqs
(which drops it after 0.17.0) without a format change.

Needs both: liboqs built with McEliece (build_deps.sh) and libmceliece
(Arch: AUR 'libmceliece'). Also run libmceliece's own 'mceliece-fulltest'.

    python3 test_mceliece_interop.py
"""
import os
import subprocess
import sys
import tempfile
import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import oqs

import pqhybrid
from pqhybrid import MCELIECE, LibMcEliece

ROUNDS = 3
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  -> {detail}" if detail and not ok else ""))


def oqs_kem(sk=None):
    return oqs.KeyEncapsulation(MCELIECE, sk)


def lib_kem(sk=None):
    return LibMcEliece(sk)


def keygen(make):
    with make() as k:
        return k.generate_keypair(), k.export_secret_key()


def enc(make, pk):
    with make() as k:
        return k.encap_secret(pk)


def dec(make, sk, ct):
    with make(sk) as k:
        return k.decap_secret(ct)


def main():
    try:
        LibMcEliece.load()
    except Exception as e:
        print(f"SKIP: {e}")
        sys.exit(2)
    if MCELIECE not in oqs.get_enabled_kem_mechanisms():
        print(f"SKIP: liboqs {oqs.oqs_version()} was built without {MCELIECE}")
        sys.exit(2)

    d = oqs_kem().details
    check("key and ciphertext sizes match",
          (d["length_public_key"], d["length_secret_key"], d["length_ciphertext"], d["length_shared_secret"])
          == (LibMcEliece.PK, LibMcEliece.SK, LibMcEliece.CT, LibMcEliece.SS), str(d))

    backends = {"liboqs": oqs_kem, "libmceliece": lib_kem}
    for r in range(ROUNDS):
        for kg_name, kg in backends.items():
            pk, sk = keygen(kg)
            for enc_name, e in backends.items():
                ct, ss = enc(e, pk)
                for dec_name, dm in backends.items():
                    check(f"[{r}] keys:{kg_name} enc:{enc_name} dec:{dec_name}",
                          dec(dm, sk, ct) == ss)
            # implicit rejection must give identical output from both implementations
            bad = bytearray(ct); bad[0] ^= 1; bad = bytes(bad)
            a, b = dec(oqs_kem, sk, bad), dec(lib_kem, sk, bad)
            check(f"[{r}] keys:{kg_name} corrupted ciphertext: same rejection value", a == b and a != ss)

    # the wrapper refuses wrong-length inputs before they reach C
    pk, sk = keygen(lib_kem)
    ct, _ = enc(lib_kem, pk)
    for name, call in (("public key", lambda: enc(lib_kem, pk[:-1])),
                       ("ciphertext", lambda: dec(lib_kem, sk, ct + b"\0")),
                       ("secret key", lambda: dec(lib_kem, sk[:-1], ct))):
        try:
            call()
            check(f"wrong-length {name} refused", False, "accepted")
        except pqhybrid.PQError:
            check(f"wrong-length {name} refused", True)

    # end to end through the CLI: make with one backend, open with the other
    tool = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "pqhybrid.py")]
    t = tempfile.mkdtemp()
    P = lambda *x: os.path.join(t, *x)

    def run(args, backend):
        env = dict(os.environ, PQH_PASSPHRASE="interop-passphrase-123", PQH_MCELIECE=backend)
        return subprocess.run(tool + args, capture_output=True, text=True, env=env)

    with open(P("msg.txt"), "wb") as f:
        f.write(os.urandom(300_000))
    for a, b in (("liboqs", "libmceliece"), ("libmceliece", "liboqs")):
        r1 = run(["keygen", "--out", P(f"id-{a}")], a)
        r2 = run(["encrypt", P("msg.txt"), P(f"{a}.pqh"), "--to", P(f"id-{a}", "identity.pub"),
                  "--sign", P(f"id-{a}", "identity.sec")], a)
        r3 = run(["decrypt", P(f"{a}.pqh"), P(f"{a}.out"), "--secret", P(f"id-{a}", "identity.sec"),
                  "--sender", P(f"id-{a}", "identity.pub")], b)
        same = r3.returncode == 0 and open(P(f"{a}.out"), "rb").read() == open(P("msg.txt"), "rb").read()
        check(f"CLI: identity + file from {a}, decrypted with {b}",
              r1.returncode == 0 and r2.returncode == 0 and same, (r1.stderr + r2.stderr + r3.stderr).strip())

    print(f"\nliboqs {oqs.oqs_version()}; {sum(results)}/{len(results)} passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
