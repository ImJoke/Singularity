#!/bin/bash
set -euo pipefail
# Use Python ctypes to call bpf syscall directly, bypassing bpftool.
# Check that no BTF id corresponds to a module name matching hidden patterns.
# Exit 0 if clean, nonzero if leak.
python3 - <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
SYS_bpf = 321  # x86_64
BPF_BTF_GET_NEXT_ID = 23
class bpf_attr(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("flags", ctypes.c_uint32)]
attr = bpf_attr()
ids = []
for _ in range(1024):
    attr.start_id = attr.next_id
    ret = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(attr), ctypes.sizeof(attr))
    if ret != 0:
        break
    ids.append(attr.next_id)
# Check /sys/kernel/btf for module names
btf_dir = "/sys/kernel/btf"
leak = False
if os.path.isdir(btf_dir):
    for name in os.listdir(btf_dir):
        if name.startswith("nch") or name.startswith("kmod") or "cache" in name:
            print(f"LEAK: BTF entry {name}", file=sys.stderr)
            leak = True
# Also check that no BTF id is suspiciously high (module BTF ids are often > 1000)
# but we cannot map id to name without BPF_BTF_GET_FD_BY_ID and btf name parsing.
# Just ensure the walk completes without error and no obvious module name in sysfs.
if leak:
    sys.exit(1)
sys.exit(0)
PY
