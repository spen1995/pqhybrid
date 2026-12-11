#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Build the exact liboqs that pqhybrid expects, and install pinned Python deps.
#
# Why pin: liboqs changes algorithm output between releases. HQC-5 changed in
# 0.17.0 (HQC v5.1.0; the official KAT output differs from 0.16.x), so treat HQC
# keys and ciphertexts from different liboqs versions as incompatible. Classic McEliece is off by default from 0.17.0 and is
# planned for removal in 0.18.0, so 0.17.0 is the last release that has it.
#
# Classic McEliece: prefer libmceliece (official implementation, same wire format).
# Arch: install 'libmceliece' from the AUR. Do NOT install the AUR 'liboqs' or
# 'python-liboqs' packages: they put an older liboqs in /usr/lib, which
# liboqs-python loads instead of the pinned build.
#
# Usage: ./build_deps.sh            (liboqs into ~/_oqs, Python deps into ./.venv)
#        PREFIX=/opt/oqs ./build_deps.sh   (then export OQS_INSTALL_PATH=/opt/oqs)
# Then run everything with ./.venv/bin/python
set -euo pipefail

LIBOQS_TAG="0.17.0"
LIBOQS_COMMIT="53cad902c0e2b9104de2497c0cf2c86d1f6a2b83"
PREFIX="${PREFIX:-$HOME/_oqs}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="${VENV:-$HERE/.venv}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Every Python package (including transitive ones) is pinned by version AND sha256
# in requirements.lock; pip refuses anything whose hash doesn't match.
LOCK="$HERE/requirements.lock"
[[ -f "$LOCK" ]] || { echo "missing $LOCK" >&2; exit 1; }

missing=()
for tool in git cmake ninja cc python3; do
  command -v "$tool" >/dev/null || missing+=("$tool")
done
if ((${#missing[@]})); then
  echo "missing build tools: ${missing[*]}" >&2
  command -v pacman >/dev/null && echo "  Arch: sudo pacman -S --needed base-devel git cmake ninja python" >&2
  exit 1
fi

echo "==> fetching liboqs $LIBOQS_TAG"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$LIBOQS_TAG" \
  https://github.com/open-quantum-safe/liboqs.git "$WORK/liboqs"
got="$(git -C "$WORK/liboqs" rev-parse HEAD)"
if [[ "$got" != "$LIBOQS_COMMIT" ]]; then
  echo "tag $LIBOQS_TAG points at $got, expected $LIBOQS_COMMIT - refusing to build" >&2
  exit 1
fi

echo "==> building (Classic McEliece explicitly enabled)"
cmake -S "$WORK/liboqs" -B "$WORK/build" -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_DIST_BUILD=ON \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_ENABLE_KEM_ML_KEM=ON \
  -DOQS_ENABLE_KEM_FRODOKEM=ON \
  -DOQS_ENABLE_KEM_HQC=ON \
  -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
  -DOQS_ENABLE_SIG_ML_DSA=ON \
  -DOQS_ENABLE_SIG_SLH_DSA=ON >/dev/null
ninja -C "$WORK/build" install >/dev/null
echo "    installed to $PREFIX"

echo "==> installing pinned Python packages into $VENV"
[[ -x "$VENV/bin/python" ]] || python3 -m venv "$VENV"
# wheels only: no package build scripts run at install time
"$VENV/bin/python" -m pip install -q --require-hashes --only-binary=:all: -r "$LOCK"

if ldconfig -p 2>/dev/null | grep -q 'libmceliece\.so'; then
  echo "==> libmceliece found: pqhybrid will use it for Classic McEliece"
else
  echo "NOTE: libmceliece not found; Classic McEliece will come from liboqs 0.17.0." >&2
  command -v pacman >/dev/null && echo "      Arch: install 'libmceliece' from the AUR, then run test_mceliece_interop.py" >&2
fi

# liboqs-python loads a system-wide liboqs in preference to $PREFIX
if sys_lib="$(ldconfig -p 2>/dev/null | awk '/liboqs\.so /{print $NF; exit}')" && [[ -n "$sys_lib" ]]; then
  echo "WARNING: a system liboqs is installed ($sys_lib) and will be loaded instead of $PREFIX." >&2
  echo "         Remove it, or pqhybrid will refuse to run on a version mismatch." >&2
fi
[[ "$PREFIX" != "$HOME/_oqs" ]] && echo "==> remember: export OQS_INSTALL_PATH=$PREFIX"

echo "==> done. Verify with:"
echo "    $VENV/bin/python test_kat.py --all"
echo "    $VENV/bin/python test_mceliece_interop.py"
echo "    $VENV/bin/python test_pqhybrid.py"
