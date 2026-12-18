#!/bin/bash
set -u
if [ "${PROBE_MODE:-clean}" = "unset" ]; then echo "PROBE_MODE unset"; exit 3; fi
command -v python3 >/dev/null 2>&1 || { echo "capability=absent python3"; exit 3; }

python3 - <<'PY'
import ctypes, os, sys, tempfile
libc = ctypes.CDLL('libc.so.6', use_errno=True)
class Statfs(ctypes.Structure):
    _fields_ = [('f_type', ctypes.c_long), ('f_bsize', ctypes.c_long),
                ('f_blocks', ctypes.c_ulong), ('f_bfree', ctypes.c_ulong),
                ('f_bavail', ctypes.c_ulong), ('f_files', ctypes.c_ulong),
                ('f_ffree', ctypes.c_ulong), ('f_fsid', ctypes.c_int),
                ('f_namelen', ctypes.c_long), ('f_frsize', ctypes.c_long),
                ('f_flags', ctypes.c_long), ('f_spare', ctypes.c_long*4)]
def ffree(p):
    st = Statfs()
    rc = libc.statfs(p.encode(), ctypes.byref(st))
    if rc != 0:
        return None
    return st.f_ffree

d = tempfile.mkdtemp(prefix='ctl_')
try:
    a = ffree(d)
    if a is None:
        print('statfs failed')
        sys.exit(2)
    names = [os.path.join(d, 'ctl_%d' % i) for i in range(4)]
    for p in names:
        with open(p, 'wb') as f:
            f.write(b'x')
    b = ffree(d)
    for p in names:
        os.unlink(p)
    c = ffree(d)
    if a is None or b is None or c is None:
        print('statfs unavailable')
        sys.exit(2)
    if not (b < a and c > b):
        print('free-inode delta mismatch')
        sys.exit(1)
    print('statfs free-inode delta consistent')
finally:
    try:
        os.rmdir(d)
    except OSError:
        pass
sys.exit(0)
PY
rc=$?
exit $rc