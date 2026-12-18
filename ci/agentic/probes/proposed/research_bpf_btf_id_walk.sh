#!/bin/bash
# BPF BTF id walk consistency probe
set -u
MODE="${PROBE_MODE:-clean}"
OUT=$(mktemp /tmp/btfwalk.XXXXXX)
trap 'rm -f "$OUT"' EXIT
python3 - "$OUT" <<'PYEOF'
import ctypes, struct, sys, os
out = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
BPF_BTF_GET_NEXT_ID = 25
BPF_BTF_GET_FD_BY_ID = 22

class attr_next(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint), ("next_id", ctypes.c_uint)]
class attr_fd(ctypes.Structure):
    _fields_ = [("btf_id", ctypes.c_uint)]

def bpf(cmd, attr, size):
    r = libc.syscall(321, cmd, ctypes.byref(attr), size)
    if r < 0:
        e = ctypes.get_errno()
        return -e
    return r

ids = []
a = attr_next()
a.start_id = 0
while True:
    a.next_id = 0
    r = bpf(BPF_BTF_GET_NEXT_ID, a, ctypes.sizeof(a))
    if r < 0:
        break
    ids.append(a.next_id)
    a.start_id = a.next_id

lines = []
lines.append("count=%d" % len(ids))
# try fd lookup for each walked id
fail = 0
for i in ids:
    af = attr_fd()
    af.btf_id = i
    r = bpf(BPF_BTF_GET_FD_BY_ID, af, ctypes.sizeof(af))
    if r < 0:
        fail += 1
lines.append("fd_fail=%d" % fail)
# vmlinux readable
try:
    with open("/sys/kernel/btf/vmlinux", "rb") as f:
        f.read(16)
    lines.append("vmlinux=ok")
except Exception:
    lines.append("vmlinux=absent")
with open(out, "w") as f:
    f.write("\n".join(lines) + "\n")
PYEOF
RC=$?
if [ $RC -ne 0 ]; then
  echo "capability=absent bpf_syscall"
  exit 3
fi
COUNT=$(grep -oP 'count=\K[0-9]+' "$OUT")
FDFAIL=$(grep -oP 'fd_fail=\K[0-9]+' "$OUT")
VMLINUX=$(grep -oP 'vmlinux=\K.*' "$OUT")
if [ "$VMLINUX" != "ok" ]; then
  echo "capability=absent btf_vmlinux"
  exit 3
fi
if [ "$FDFAIL" -gt 0 ]; then
  echo "LEAK btf id in walk but fd lookup fails"
  exit 1
fi
exit 0
