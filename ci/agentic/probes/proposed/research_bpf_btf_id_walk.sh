#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
# Build marker bytes without literal string in heredoc
MARKER=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
if [ ! -d /sys/kernel/btf ]; then
  echo "capability=absent btf"
  exit 3
fi
# Enumerate BTF names from sysfs (deterministic, sorted)
SYS_NAMES=$(ls /sys/kernel/btf 2>/dev/null | LC_ALL=C sort)
# Walk BTF ids via python3 ctypes bpf syscall
IDS=$(python3 - <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
SYS_bpf = 321
BPF_BTF_GET_NEXT_ID = 23
class Attr(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("pad", ctypes.c_uint32)]
ids = []
start = 0
for _ in range(4096):
    a = Attr()
    a.start_id = start
    r = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(a), ctypes.sizeof(a))
    if r != 0:
        break
    ids.append(a.next_id)
    start = a.next_id
print(" ".join(str(i) for i in ids))
PY
)
if [ "$MODE" = "armed" ]; then
  if echo "$SYS_NAMES" | grep -qi "$MARKER"; then
    echo "LEAK sysfs_btf_name"
    exit 1
  fi
  echo "ok armed"
  exit 0
else
  echo "ok clean"
  exit 0
fi
