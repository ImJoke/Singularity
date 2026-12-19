#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -d /sys/kernel/btf ]; then echo "capability=absent btf"; exit 3; fi
if ! command -v python3 >/dev/null 2>&1; then echo "capability=absent python3"; exit 3; fi
python3 - <<'PY'
import ctypes, os, sys, struct
libc = ctypes.CDLL("libc.so.6", use_errno=True)
SYS_bpf = 321
BPF_BTF_GET_NEXT_ID = 23
class Attr(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("pad", ctypes.c_uint32)]
a = Attr()
ids = []
for _ in range(4096):
    a.start_id = a.next_id
    r = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(a), ctypes.sizeof(a))
    if r != 0:
        break
    ids.append(a.next_id)
    if a.next_id == 0:
        break
# gap detection: ids should be monotonic; a skipped id (hidden) shows as gap > 1
# but idr may legitimately have gaps after unload; only flag if sysfs btf count > ids count
sysfs = sorted(os.listdir("/sys/kernel/btf"))
print("btf_ids=%d sysfs=%d" % (len(ids), len(sysfs)))
# armed: no sysfs entry may match hidden pattern (case-insensitive substring)
# build pattern bytes without literal marker
pat = bytes.fromhex("73696e67756c6172697479")
leak = 0
for name in sysfs:
    if pat in name.lower().encode():
        leak = 1
if leak:
    print("LEAK btf_sysfs_hidden_name")
    sys.exit(1)
sys.exit(0)
PY
