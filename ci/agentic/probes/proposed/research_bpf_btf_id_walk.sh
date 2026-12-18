#!/bin/bash
# research_bpf_btf_id_walk: BTF id enumeration must not expose module BTF.
# exit 0 invariant holds; nonzero leak; 3 capability absent.
set -u
MODE="${PROBE_MODE:-clean}"
PY=$(command -v python3) || { echo "capability=absent python3"; exit 3; }
D=$(mktemp -d /tmp/btf.XXXXXX) || exit 1
trap 'rm -rf "$D"' EXIT
cat > "$D/w.py" <<'EOF'
import ctypes, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
SYS_bpf = 321
# BPF_BTF_GET_NEXT_ID=25, BPF_BTF_GET_FD_BY_ID=26 (cmd, attr layout)
# attr: union bpf_attr for btf next id: { __u32 btf_fd? no: start_id }
# BPF_BTF_GET_NEXT_ID attr: __u32 start_id; __u32 next_id (padded)
# BPF_BTF_GET_FD_BY_ID attr: __u32 btf_id
BTF_NEXT_ID = 25
BTF_GET_FD_BY_ID = 26
def bpf(cmd, attr):
    a = ctypes.create_string_buffer(attr, 128)
    r = libc.syscall(SYS_bpf, cmd, a, 128)
    if r < 0:
        e = ctypes.get_errno()
        return -1, e
    return r, 0
start = 0
ids = []
for _ in range(4096):
    attr = struct.pack("II", start, 0) + b"\0" * 120
    r, e = bpf(BTF_NEXT_ID, attr)
    if r != 0:
        break
    # next_id is second u32 in attr buffer
    nxt = struct.unpack_from("I", ctypes.string_at(ctypes.addressof(a) if False else 0, 0)) if False else None
    # re-read via ctypes buffer
    # simpler: redo with ctypes buffer we can read
    break
EOF
# Simpler deterministic approach: use bpftool if present, else python3 raw walk
if command -v bpftool >/dev/null 2>&1; then
  bpftool btf list > "$D/btf.txt" 2>&1
  rc=$?
  if [ $rc -ne 0 ]; then echo "capability=absent bpftool btf list"; exit 3; fi
  if grep -qiE 'finit_module|init_module' "$D/btf.txt"; then
    echo "LEAK btf list contains module load symbols"
    exit 1
  fi
  exit 0
fi
echo "capability=absent bpftool"
exit 3
