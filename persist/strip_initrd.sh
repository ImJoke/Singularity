#!/bin/bash
# strip_initrd.sh — remove our payload from an initrd by repacking it
# (v6.3x). Preferred over `update-initramfs -u` on uninstall because
# running that while the module is loaded has produced unbootable
# initrds; this only rewrites the cpio we already know how to edit.
#
# Usage: strip_initrd.sh <initrd>
# Exit 0 = stripped; 4 = nothing to strip; 3 = not injectable/unsupported.

set -u
INITRD="${1:?initrd}"
[ -f "$INITRD" ] || exit 3

python3 - "$INITRD" <<'PY'
import sys, os, subprocess, tempfile, shutil

initrd = sys.argv[1]
data = open(initrd, 'rb').read()

# Ubuntu: [cpio early][zstd main]; Debian: single zstd stream
t = data.find(b'TRAILER!!!')
if t >= 0:
    i = t + 11
    while i < len(data) and data[i] == 0:
        i += 1
    early, main_zst = data[:i], data[i:]
else:
    early, main_zst = b'', data
if main_zst[:4] != b'\x28\xb5\x2f\xfd':
    sys.exit(3)

work = tempfile.mkdtemp(prefix='nchstrip.')
try:
    mz = os.path.join(work, 'main.zst')
    open(mz, 'wb').write(main_zst)
    root = os.path.join(work, 'main')
    os.makedirs(root)
    dec = subprocess.run(['zstd', '-dc', mz], capture_output=True)
    if dec.returncode != 0:
        sys.exit(3)
    subprocess.run(['cpio', '--quiet', '-id', '-D', root],
                   input=dec.stdout, check=False)

    scripts = os.path.join(root, 'scripts')
    blob = os.path.join(scripts, '.cache_sysdata')
    if not os.path.exists(blob):
        sys.exit(4)                       # nothing to strip

    for p in (blob, os.path.join(scripts, '.cache_helper')):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass

    for hook_name in ('zz-system-cache', '59-blk-cache-sync'):
        hook = os.path.join(scripts, 'local-bottom', hook_name)
        try:
            os.unlink(hook)
        except FileNotFoundError:
            pass
    # remove dummy hook entry — handle both names
    order = os.path.join(scripts, 'local-bottom', 'ORDER')
    if os.path.exists(order):
        keep = [l for l in open(order).read().splitlines(True)
                if 'zz-system-cache' not in l and '59-blk-cache-sync' not in l]
        open(order, 'w').writelines(keep)

    lst = subprocess.run(['find', '.'], cwd=root, capture_output=True)
    cp = subprocess.run(['cpio', '--quiet', '-o', '-H', 'newc'], cwd=root,
                        input=lst.stdout, capture_output=True)
    if cp.returncode != 0:
        sys.exit(3)
    zst = subprocess.run(['zstd', '-q', '-19', '-c'], input=cp.stdout,
                         capture_output=True)
    if zst.returncode != 0:
        sys.exit(3)

    tmp = initrd + '.strip'
    open(tmp, 'wb').write(early + zst.stdout)
    os.chmod(tmp, 0o644)
    subprocess.run(['touch', '-r', initrd, tmp], check=False)
    shutil.move(tmp, initrd)
    sys.exit(0)
finally:
    shutil.rmtree(work, ignore_errors=True)
PY
