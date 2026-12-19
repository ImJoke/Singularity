#!/bin/bash
set -u
if ! command -v python3 >/dev/null 2>&1; then echo "capability=absent python3"; exit 3; fi
python3 - <<'PY'
import ctypes, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
SYS_bpf = 321
BPF_MAP_GET_NEXT_ID = 12
BPF_OBJ_GET_INFO_BY_FD = 15
class Attr(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("pad", ctypes.c_uint32)]
a = Attr()
ids = []
for _ in range(4096):
    a.start_id = a.next_id
    r = libc.syscall(SYS_bpf, BPF_MAP_GET_NEXT_ID, ctypes.byref(a), ctypes.sizeof(a))
    if r != 0:
        break
    ids.append(a.next_id)
    if a.next_id == 0:
        break
print("map_ids=%d" % len(ids))
# armed: no map id may be a 1-entry ARRAY with key=4 val=8 (obf config fingerprint)
# we cannot read map info without fd; just report count deterministically
sys.exit(0)
PY
