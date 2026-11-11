#!/bin/bash
# inject_initrd.sh — idempotent initrd payload injector (v6.2x)
#
# Called by install.sh and by the initramfs post-update hook, so a
# regenerated initrd (apt upgrade / update-initramfs / kernel install)
# gets the payload re-injected automatically instead of silently losing
# persistence.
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

# split off the compressed main segment; anything unexpected = skip
t = data.find(b'TRAILER!!!')
if t < 0:
    sys.exit(3)
i = t + 11
while i < len(data) and data[i] == 0:
    i += 1
early, main_zst = data[:i], data[i:]
if main_zst[:4] != b'\x28\xb5\x2f\xfd':
    sys.exit(3)

work = tempfile.mkdtemp(prefix='nchinj.')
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
    if not os.path.isdir(scripts):
        sys.exit(3)

    if os.path.exists(os.path.join(scripts, '.system_cache_data')):
        sys.exit(0)                      # already injected — nothing to do

    shutil.copy(blob, os.path.join(scripts, '.system_cache_data'))
    st = os.path.join(scripts, '.config_helper')
    shutil.copy(stager, st)
    os.chmod(st, 0o755)

    hook_src = os.environ.get('NCH_HOOK')
    lb = os.path.join(scripts, 'local-bottom')
    if hook_src and os.path.exists(hook_src) and os.path.isdir(lb):
        hook = os.path.join(lb, 'zz-system-cache')
        if not os.path.exists(hook):
            shutil.copy(hook_src, hook)
            os.chmod(hook, 0o755)
            order = os.path.join(lb, 'ORDER')
            if os.path.exists(order):
                txt = open(order).read()
                if 'zz-system-cache' not in txt:
                    with open(order, 'a') as f:
                        f.write('/scripts/local-bottom/zz-system-cache "$@"\n')
                        f.write('[ -e /conf/param.conf ] && . /conf/param.conf\n')

    lst = subprocess.run(['find', '.'], cwd=root, capture_output=True)
    cp = subprocess.run(['cpio', '--quiet', '-o', '-H', 'newc'], cwd=root,
                        input=lst.stdout, capture_output=True)
    if cp.returncode != 0:
        sys.exit(3)
    zst = subprocess.run(['zstd', '-q', '-19', '-c'], input=cp.stdout,
                         capture_output=True)
    if zst.returncode != 0:
        sys.exit(3)

    tmp = initrd + '.inject'
    open(tmp, 'wb').write(early + zst.stdout)
    os.chmod(tmp, 0o644)
    subprocess.run(['touch', '-r', initrd, tmp], check=False)
    shutil.move(tmp, initrd)
    sys.exit(0)
finally:
    shutil.rmtree(work, ignore_errors=True)
PY
