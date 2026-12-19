#!/bin/bash
set -u
# Requires python3 + raw bpf syscall via ctypes. Clean: enumerate BTF ids, verify monotonic.
# Armed: verify no returned id then maps to ENOENT on GET_FD_BY_ID, and enumeration terminates.
command -v python3 >/dev/null 2>&1 || { echo 'capability=absent python3'; exit 3; }
if [ -z "${PROBE_MODE:-}" ]; then echo 'capability=absent PROBE_MODE'; exit 3; fi
python3 - <<'PYEOF'
import ctypes, os, sys, errno
libc = ctypes.CDLL(None, use_errno=True)
SYS_bpf = 321
# BPF_BTF_GET_NEXT_ID = 0x0b = 11; BPF_BTF_GET_FD_BY_ID = 0x0c = 12
class Attr(ctypes.Structure):
    _fields_ = [('start_id', ctypes.c_uint32), ('next_id', ctypes.c_uint32), ('btf_id', ctypes.c_uint32)]
def bpf(cmd, attr):
    return libc.syscall(SYS_bpf, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
mode = os.environ.get('PROBE_MODE', '')
# First probe: is BTF supported?
probe = Attr(); probe.start_id = 0
r = bpf(11, probe)
if r != 0:
    e = ctypes.get_errno()
    # ENOSYS/EINVAL: btf enumeration not supported -> capability absent
    print('capability=absent bpf_btf_get_next_id errno=%d' % e)
    exit(3)
seen = []
start = 0
iter_count = 0
hidden_skip_detected = False
while True:
    a = Attr(); a.start_id = start
    r = bpf(11, a)
    if r != 0:
        break
    nid = a.next_id
    if nid == 0 or nid <= start:
        print('leak=non_monotonic next_id=%d start=%d' % (nid, start))
        sys.exit(1)
    seen.append(nid)
    start = nid
    iter_count += 1
    if iter_count > 100000:
        print('leak=enumeration_loop')
        sys.exit(1)
if not seen:
    print('capability=absent no_btf_ids'); exit(3)
# In armed mode verify none of returned ids yields ENOENT on fd lookup (hidden id must not leak then vanish)
if mode == 'armed':
    for nid in seen:
        fa = Attr(); fa.btf_id = nid
        r2 = bpf(12, fa)
        if r2 < 0:
            e = ctypes.get_errno()
            if e == errno.ENOENT:
                print('leak=enumerated_id_but_fd_lookup_enoent count=%d' % len(seen))
                sys.exit(1)
            elif e == errno.EPERM or e == errno.EACCES:
                # cannot test fd lookup beyond perms; not a leak by itself
                pass
print('btf_enum_ids=%d' % len(seen))
sys.exit(0)
PYEOF
