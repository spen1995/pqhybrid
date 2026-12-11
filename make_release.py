# SPDX-License-Identifier: GPL-3.0-only
"""Build a reproducible release archive: releases/pqhybrid-<version>.zip

Same inputs always give the same archive (fixed timestamps, sorted entries, fixed
permissions), so anyone can rebuild it and compare the SHA-256. Files are stored
uncompressed: deflate output differs between zlib builds, so compressed archives
are only reproducible on identical machines. Only files with a shebang are
marked executable.

    python3 make_release.py [--out DIR]
"""
import argparse
import hashlib
import os
import zipfile

FILES = ["pqhybrid.py", "pqkat.py", "fuzz_decrypt.py", "stress_test.py", "test_pqhybrid.py",
         "test_kat.py", "test_mceliece_interop.py", "make_release.py", "build_deps.sh",
         "requirements.in", "requirements.lock", "CHANGELOG.md", ".gitignore",
         "LICENSE", "README.md", "SECURITY.md", "THREAT_MODEL.md", "PROTOCOL.md", "BENCHMARKS.md",
         "CONTRIBUTING.md", "TESTING.md", "THIRD_PARTY_NOTICES.md",
         "vectors/slh_dsa_sha2_256s_acvp.json", "vectors/NOTICE.md"]
STAMP = (2026, 12, 11, 0, 0, 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="releases")
    a = ap.parse_args()
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "pqhybrid.py")) as f:
        version = next(line.split('"')[1] for line in f if line.startswith("__version__"))
    root = f"pqhybrid-{version}"
    os.makedirs(a.out, exist_ok=True)
    out = os.path.join(a.out, root + ".zip")
    dirs = sorted({root + "/"} | {f"{root}/{os.path.dirname(f)}/" for f in FILES if "/" in f})
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
        for d in dirs:
            zi = zipfile.ZipInfo(d, date_time=STAMP)
            zi.external_attr = (0o40755 << 16) | 0x10
            z.writestr(zi, b"")
        for name in sorted(FILES):
            with open(os.path.join(here, name), "rb") as f:
                data = f.read()
            zi = zipfile.ZipInfo(f"{root}/{name}", date_time=STAMP)
            zi.compress_type = zipfile.ZIP_STORED
            zi.external_attr = (0o100755 if data[:2] == b"#!" else 0o100644) << 16
            z.writestr(zi, data)
    with open(out, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    print(f"{out}  {os.path.getsize(out):,} bytes")
    print(f"sha256 {digest}")


if __name__ == "__main__":
    main()
