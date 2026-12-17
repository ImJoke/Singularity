#!/bin/bash
# strip_initrd.sh — remove our payload from an initrd by repacking it
# in place (same inode, so the module's stat spoof baseline stays valid).
#
# Usage: strip_initrd.sh <initrd>
# Exit 0 = stripped; 4 = nothing to strip; 3 = not injectable/unsupported.

set -u
INITRD="${1:?initrd}"
[ -f "$INITRD" ] || exit 3
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
EDIT="$SELF_DIR/cpio_edit.py"

python3 - "$INITRD" "$EDIT" <<'PY'
import sys, os, subprocess, tempfile, shutil

initrd, edit = sys.argv[1], sys.argv[2]
data = open(initrd, 'rb').read()

DEC = {'zst': ['zstd', '-dc'], 'lz4': ['lz4', '-dc'],
       'gz': ['gzip', '-dc'], 'xz': ['xz', '-dc']}
ENC = {'zst': ['zstd', '-q', '-19', '-c'],
       'lz4': ['lz4', '-lqf', '-', '/dev/stdout'],
       'gz': ['gzip', '-1', '-c'],
       'xz': ['xz', '-9', '-c']}

def detect(d):
    if d[:4] == b'\x28\xb5\x2f\xfd': return 'zst'
    if d[:4] == b'\x04\x22\x4d\x18': return 'lz4'
    if d[:4] == b'\x02\x21\x4c\x18': return 'lz4'
    if d[:2] == b'\x1f\x8b':        return 'gz'
    if d[:6] == b'\xfd7zXZ\x00':    return 'xz'
    return None

# Reuse the injector's layout logic (header-walked trailer, hybrid raw+zstd,
# raw cpio) so strip and inject can never disagree about the layout.
sys.path.insert(0, os.path.dirname(edit))
from initrd_inject import split_initrd
parts = split_initrd(data)
if not parts:
    sys.exit(3)
early, main, comp = parts

work = tempfile.mkdtemp(prefix='nchstrip.')
try:
    cp = os.path.join(work, 'main.cpio')
    if comp == 'cpio':
        open(cp, 'wb').write(main)
    else:
        dec = subprocess.run(DEC[comp], input=main, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if dec.returncode != 0:
            sys.exit(3)
        open(cp, 'wb').write(dec.stdout)

    rc = subprocess.run([sys.executable, edit, 'strip', cp]).returncode
    if rc == 4:
        sys.exit(4)
    if rc != 0:
        sys.exit(3)

    if comp == 'cpio':
        enc_out = open(cp, 'rb').read()
    else:
        enc = subprocess.run(ENC[comp], input=open(cp, 'rb').read(),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if enc.returncode != 0:
            sys.exit(3)
        enc_out = enc.stdout

    new = early + enc_out
    if len(new) < 1000000:
        sys.exit(3)
    # Space guard: an in-place truncate+rewrite frees the old blocks first,
    # but a recompressed image can grow (gzip -1) — refuse rather than risk a
    # partial overwrite of the live initrd.
    st = os.statvfs(os.path.dirname(initrd) or '.')
    free = st.f_bavail * st.f_frsize
    with open(initrd, 'rb') as _f:
        cur = _f.seek(0, os.SEEK_END)   # stat is spoofed while the module is armed
    if len(new) > cur and free < (len(new) - cur) + 8 * 1024 * 1024:
        sys.exit(3)
    # in-place: truncate and rewrite the same inode
    with open(initrd, 'r+b') as f:
        f.write(new)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
    # Self-check the written image: it must parse, decompress and contain no
    # payload member. On any doubt restore the original bytes (still in RAM).
    ok = False
    try:
        d2 = open(initrd, 'rb').read()
        p2 = split_initrd(d2)
        if p2:
            e2, m2, c2 = p2
            if c2 != 'cpio':
                r2 = subprocess.run(DEC[c2], input=m2, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                m2 = r2.stdout if r2.returncode == 0 else b''
            blob2 = e2 + m2
            # Use the shared artifact list: a partial strip that leaves
            # .cache_hash, zz-netcore or the ORDER line must fail too.
            try:
                sys.path.insert(0, os.path.dirname(edit))
                from cpio_edit import ARTIFACTS
            except ImportError:
                ARTIFACTS = {'.cache_sysdata', '.cache_helper', '.cache_hash'}
            ok = bool(m2) and not any(
                a.encode() in blob2 for a in ARTIFACTS)
    except OSError:
        ok = False
    if not ok:
        with open(initrd, 'r+b') as f:
            f.write(data)
            f.truncate()
            f.flush()
            os.fsync(f.fileno())
        sys.exit(3)
    sys.exit(0)
finally:
    shutil.rmtree(work, ignore_errors=True)
PY
