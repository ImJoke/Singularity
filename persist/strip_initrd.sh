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
       'gz': ['gzip', '-9', '-c'],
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
        dec = subprocess.run(DEC[comp], input=main, capture_output=True)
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
                             capture_output=True)
        if enc.returncode != 0:
            sys.exit(3)
        enc_out = enc.stdout

    new = early + enc_out
    if len(new) < 1000000:
        sys.exit(3)
    # in-place: truncate and rewrite the same inode
    with open(initrd, 'r+b') as f:
        f.write(new)
        f.truncate()
    sys.exit(0)
finally:
    shutil.rmtree(work, ignore_errors=True)
PY
