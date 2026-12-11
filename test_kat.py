# SPDX-License-Identifier: GPL-3.0-only
"""Known-answer tests for every liboqs algorithm pqhybrid uses.

KEMs and ML-DSA-87: liboqs's own KAT output, rebuilt through the same Python calls
pqhybrid makes, compared with the official liboqs 0.17.0 hashes.
SLH-DSA-SHA2-256s: NIST ACVP (FIPS 205) key generation, signing and verification
vectors from vectors/, including signatures that must be rejected.

A mismatch means the loaded liboqs produces different keys or ciphertexts than the
pinned version: identities and files made with one may not work with the other.
(Classic McEliece from libmceliece is checked by test_mceliece_interop.py and
libmceliece's own mceliece-fulltest.)

    python3 test_kat.py          # first vector per algorithm, quick ACVP subset
    python3 test_kat.py --all    # every vector (SLH-DSA signing takes ~5 s)
"""
import sys

import pqhybrid
import pqkat
from pqkat import oqs


def main():
    full = "--all" in sys.argv
    print(f"liboqs {oqs.oqs_version()} (pqhybrid pinned to {pqhybrid.LIBOQS_VERSION})")
    failed, total = 0, 0
    for alg in pqhybrid.KEM_WANTED + [pqhybrid.SIG_PQ]:
        total += 1
        n = (10 if "McEliece" in alg else 100) if full else 1
        if alg not in oqs.get_enabled_kem_mechanisms() + oqs.get_enabled_sig_mechanisms():
            print(f"SKIP {alg} (not in this liboqs build)")
            total -= 1
            continue
        why = pqkat.check_kat(alg, full)
        failed += why is not None
        print(f"{'PASS' if why is None else 'FAIL'} {alg} ({n} vector{'s' if n > 1 else ''})"
              + (f"  {why}" if why else ""))
    total += 1
    passed, count, fails = pqkat.check_slh_acvp(pqhybrid.SIG_SLH, quick=not full)
    failed += bool(fails)
    print(f"{'PASS' if not fails else 'FAIL'} {pqhybrid.SIG_SLH} (NIST ACVP: {passed}/{count} cases)"
          + (f"  {', '.join(fails[:5])}" if fails else ""))
    print(f"\n{total - failed}/{total} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
