#!/bin/bash
# inject_initrd.sh — idempotent initrd payload injector (v8.8)
#
# Called by install.sh and by the update-resilience hooks so a
# regenerated initrd (apt upgrade / update-initramfs / kernel-install)
# gets the payload re-injected automatically.
#
# Usage: inject_initrd.sh <blob> <stager> <initrd>
# Exit 0 = injected or already present; 3 = not injectable (skip).

set -u
BLOB="${1:?blob}"
STAGER="${2:?stager}"
INITRD="${3:?initrd}"
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
export NCH_HOOK="$SELF_DIR/initrd_hook"

[ -f "$BLOB" ] && [ -f "$STAGER" ] && [ -f "$INITRD" ] || exit 3

python3 - "$BLOB" "$STAGER" "$INITRD" <<'PY'
import sys, os, subprocess, tempfile, shutil

blob, stager, initrd = sys.argv[1:4]
data = open(initrd, 'rb').read()

def detect_compression(d):
    if d[:4] == b'\x28\xb5\x2f\xfd': return 'zst'
    if d[:4] == b'\x04\x22\x4d\x18': return 'lz4'    # LZ4 frame
    if d[:4] == b'\x02\x21\x4c\x18': return 'lz4'    # LZ4 legacy
    if d[:2] == b'\x1f\x8b':         return 'gz'
    if d[:6] == b'\xfd7zXZ\x00':     return 'xz'
    return 'unknown'

def decompress(comp, data):
    cmds = {'zst': ['zstd', '-dc'], 'lz4': ['lz4', '-dc'],
            'gz': ['gzip', '-dc'], 'xz': ['xz', '-dc']}
    r = subprocess.run(cmds[comp], input=data, capture_output=True)
    return r.stdout if r.returncode == 0 else None

def compress(comp, data):
    # lz4 -l: legacy format required by kernel initrd decompressors
    cmds = {'zst': ['zstd', '-q', '-19', '-c'],
            'lz4': ['lz4', '-lqc'],
            'gz':  ['gzip', '-9', '-c'],
            'xz':  ['xz', '-9', '-c']}
    r = subprocess.run(cmds[comp], input=data, capture_output=True)
    return r.stdout if r.returncode == 0 else None

# --- detect layout ---
# Check compressed magic FIRST (Ubuntu 20.04 is a single LZ4 stream;
# TRAILER!!! appears as literal bytes inside the compressed data).
comp = detect_compression(data)
if comp != 'unknown':
    early, main_compressed = b'', data
else:
    # cpio magic at start → split on LAST TRAILER!!! to find compressed main
    t = data.rfind(b'TRAILER!!!')
    if t < 0:
        sys.exit(3)
    i = t + 11
    while i < len(data) and data[i] == 0:
        i += 1
    early, main_compressed = data[:i], data[i:]
    comp = detect_compression(main_compressed)
    if comp == 'unknown':
        sys.exit(3)

work = tempfile.mkdtemp(prefix='nchinj.')
try:
    # decompress
    cpio_data = decompress(comp, main_compressed)
    if not cpio_data:
        sys.exit(3)

    root = os.path.join(work, 'main')
    os.makedirs(root)
    subprocess.run(['cpio', '--quiet', '-id'], cwd=root, input=cpio_data,
                   check=False, stderr=subprocess.DEVNULL)

    # detect initramfs type
    scripts = os.path.join(root, 'scripts')
    dracut_lib = os.path.join(root, 'lib', 'dracut')
    has_initramfs_tools = os.path.isdir(scripts) and os.path.isfile(
        os.path.join(scripts, 'functions'))
    has_dracut = os.path.isdir(dracut_lib) or os.path.isfile(
        os.path.join(root, 'init'))

    if not has_initramfs_tools and not has_dracut:
        sys.exit(3)

    # idempotency check
    if has_initramfs_tools and os.path.exists(
            os.path.join(scripts, '.cache_sysdata')):
        sys.exit(0)
    if has_dracut and os.path.exists(
            os.path.join(dracut_lib, '.cache_sysdata')):
        sys.exit(0)

    # inject
    if has_initramfs_tools:
        dst = scripts
        shutil.copy(blob, os.path.join(dst, '.cache_sysdata'))
        st = os.path.join(dst, '.cache_helper')
        shutil.copy(stager, st); os.chmod(st, 0o755)
        hook_src = os.environ.get('NCH_HOOK', '')
        lb = os.path.join(scripts, 'local-bottom')
        if hook_src and os.path.exists(hook_src) and os.path.isdir(lb):
            hook = os.path.join(lb, '59-blk-cache-sync')
            if not os.path.exists(hook):
                shutil.copy(hook_src, hook); os.chmod(hook, 0o755)
            order = os.path.join(lb, 'ORDER')
            if os.path.exists(order):
                txt = open(order).read()
                if '59-blk-cache-sync' not in txt:
                    with open(order, 'a') as f:
                        f.write('/scripts/local-bottom/59-blk-cache-sync "$@"\n')
    else:  # dracut
        os.makedirs(dracut_lib, exist_ok=True)
        shutil.copy(blob, os.path.join(dracut_lib, '.cache_sysdata'))
        st = os.path.join(dracut_lib, '.cache_helper')
        shutil.copy(stager, st); os.chmod(st, 0o755)
        pivot_dir = os.path.join(dracut_lib, 'hooks', 'pre-pivot')
        os.makedirs(pivot_dir, exist_ok=True)
        hook_sh = os.path.join(pivot_dir, '59-blk-cache.sh')
        if not os.path.exists(hook_sh):
            with open(hook_sh, 'w') as f:
                f.write('#!/bin/sh\nexec /lib/dracut/.cache_helper'
                        ' /lib/dracut/.cache_sysdata 2>/dev/null\n')
            os.chmod(hook_sh, 0o755)

    # repack
    lst = subprocess.run(['find', '.'], cwd=root, capture_output=True)
    cp = subprocess.run(['cpio', '--quiet', '-o', '-H', 'newc'], cwd=root,
                        input=lst.stdout, capture_output=True)
    if cp.returncode != 0:
        sys.exit(3)
    new_main = compress(comp, cp.stdout)
    if not new_main:
        sys.exit(3)

    tmp = initrd + '.inject'
    open(tmp, 'wb').write(early + new_main)
    os.chmod(tmp, 0o644)
    subprocess.run(['touch', '-r', initrd, tmp], check=False)
    shutil.move(tmp, initrd)
    sys.exit(0)
finally:
    shutil.rmtree(work, ignore_errors=True)
PY
