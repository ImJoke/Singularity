#!/bin/bash
# BTF id enumeration gap probe
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -d /sys/kernel/btf ]; then
echo "capability=absent /sys/kernel/btf"
exit 3
fi
python3 - <<'PYEOF'
import ctypes, os, struct, sys
mode = os.environ.get("PROBE_MODE", "clean")
libc = ctypes.CDLL(None, use_errno=True)
BPF_BTF_GET_NEXT_ID = 0x1d
BPF_BTF_GET_FD_BY_ID = 0x1c
class bpf_attr(ctypes.Union):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("btf_id", ctypes.c_uint32)]
attr = bpf_attr()
attr.start_id = 0
ret = libc.syscall(314, BPF_BTF_GET_NEXT_ID, ctypes.byref(attr), 4)
if ret != 0:
    print("capability=absent bpf syscall")
    sys.exit(3)
ids = []
start = 0
for _ in range(4096):
    attr = bpf_attr()
    attr.start_id = start
    ret = libc.syscall(314, BPF_BTF_GET_NEXT_ID, ctypes.byref(attr), 4)
    if ret != 0:
        break
    nid = attr.next_id
    if nid == 0 or nid <= start:
        break
    ids.append(nid)
    start = nid
# armed: hidden id must not appear; walk must be monotonic and gap-free except hidden
if mode == "armed":
    # detect double-skip: two consecutive gaps > 1 in id sequence
    prev = 0
    gaps = 0
    for i in ids:
        if i - prev > 1:
            gaps += 1
        prev = i
    # one gap = hidden id skipped (expected); two+ gaps = inconsistent walk
    if gaps > 1:
        print("LEAK: BTF id walk has multiple gaps (inconsistent hiding)")
        sys.exit(1)
print("btf_ids=%d" % len(ids))
PYEOF
rc=$?
exit $rc
