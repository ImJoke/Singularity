#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -d /sys/kernel/btf ]; then
  echo "capability=absent btf_sysfs"
  exit 3
fi
# Control: vmlinux BTF must be present and readable.
if [ ! -r /sys/kernel/btf/vmlinux ]; then
  echo "capability=absent btf_vmlinux_unreadable"
  exit 3
fi
PAT=$(printf '\x2e\x63\x61\x63\x68\x65\x5f')
MOD=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
LEAK=0
# Enumerate BTF object names in sysfs; names are filenames.
for f in /sys/kernel/btf/*; do
  b=$(basename "$f")
  case "$b" in
    *"$PAT"*|*"$MOD"*) LEAK=1 ;;
  esac
done
# Raw bpf(BPF_BTF_GET_NEXT_ID) walk via python3 ctypes if available.
if command -v python3 >/dev/null 2>&1; then
  OUT=$(python3 - <<'PY' 2>/dev/null
import ctypes, os, struct
libc = ctypes.CDLL(None, use_errno=True)
SYS_bpf = 321
BPF_BTF_GET_NEXT_ID = 23
class Attr(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("pad", ctypes.c_uint32)]
attr = Attr()
ids = []
for _ in range(4096):
    attr.start_id = attr.next_id
    r = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(attr), ctypes.sizeof(attr))
    if r != 0:
        break
    ids.append(attr.next_id)
print("ids=" + ",".join(str(i) for i in ids[:64]))
PY
)
  if echo "$OUT" | grep -q '^ids='; then
    : # enumeration succeeded; sysfs name check above is primary
  fi
fi
if [ "$MODE" = "armed" ] && [ "$LEAK" -eq 1 ]; then
  echo "LEAK btf_enum"
  exit 1
fi
echo "ok btf_enum mode=$MODE"
exit 0
