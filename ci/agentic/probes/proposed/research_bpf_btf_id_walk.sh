#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -d /sys/kernel/btf ]; then
  echo "capability=absent btf"
  exit 3
fi
# Count BTF entries via sysfs (deterministic)
SYS_COUNT=$(ls /sys/kernel/btf 2>/dev/null | wc -l)
# Walk BTF ids via python3 ctypes bpf()
WALK_COUNT=$(python3 - <<'PY'
import ctypes, os, struct
libc = ctypes.CDLL("libc.so.6", use_errno=True)
SYS_bpf = 321
BPF_BTF_GET_NEXT_ID = 23
class Attr(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("pad", ctypes.c_uint32)]
attr = Attr()
count = 0
start = 0
for _ in range(4096):
    attr.start_id = start
    attr.next_id = 0
    r = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(attr), ctypes.sizeof(attr))
    if r != 0:
        break
    if attr.next_id == 0 or attr.next_id == start:
        break
    count += 1
    start = attr.next_id
print(count)
PY
)
if [ "$MODE" = "armed" ]; then
  if [ "$WALK_COUNT" -gt "$SYS_COUNT" ]; then
    echo "leak=btf_id_walk_exceeds_sysfs"
    exit 1
  fi
  echo "ok=btf_walk_consistent"
  exit 0
else
  echo "ok=clean_baseline"
  exit 0
fi
