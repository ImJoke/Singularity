#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
# Build hidden pattern bytes without literal marker in heredoc
PAT=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
# Check bpf syscall availability via python3 ctypes
python3 - <<'PY'
import ctypes, os, sys, errno
libc = ctypes.CDLL(None, use_errno=True)
SYS_bpf = 321  # x86_64
class BtfGetNextId(ctypes.Structure):
    _fields_ = [("start_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32)]
class BtfGetFdById(ctypes.Structure):
    _fields_ = [("btf_id", ctypes.c_uint32), ("btf_fd", ctypes.c_uint32)]
class BtfInfo(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char * 64), ("id", ctypes.c_uint32), ("kernel_btf", ctypes.c_uint32)]
BPF_BTF_GET_NEXT_ID = 11
BPF_BTF_GET_FD_BY_ID = 12
BPF_OBJ_GET_INFO_BY_FD = 15
# Probe availability
attr = BtfGetNextId(0, 0)
rc = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(attr), ctypes.sizeof(attr))
if rc != 0 and ctypes.get_errno() in (errno.ENOSYS, errno.EPERM, errno.EACCES):
    print("capability=absent bpf_btf")
    sys.exit(3)
# Walk ids
ids = []
start = 0
for _ in range(4096):
    a = BtfGetNextId(start, 0)
    rc = libc.syscall(SYS_bpf, BPF_BTF_GET_NEXT_ID, ctypes.byref(a), ctypes.sizeof(a))
    if rc != 0:
        break
    if a.next_id == 0 or a.next_id <= start:
        break
    ids.append(a.next_id)
    start = a.next_id
# For each id, get fd and info name
names = []
for bid in ids:
    fa = BtfGetFdById(bid, 0)
    rc = libc.syscall(SYS_bpf, BPF_BTF_GET_FD_BY_ID, ctypes.byref(fa), ctypes.sizeof(fa))
    if rc != 0:
        continue
    fd = fa.btf_fd
    info = BtfInfo()
    ia = ctypes.create_string_buffer(ctypes.sizeof(info))
    ctypes.memmove(ia, ctypes.byref(info), ctypes.sizeof(info))
    # BPF_OBJ_GET_INFO_BY_FD attr: bpf_fd, info_len, info ptr
    class ObjInfo(ctypes.Structure):
        _fields_ = [("bpf_fd", ctypes.c_uint32), ("info_len", ctypes.c_uint32), ("info", ctypes.c_void_p)]
    oi = ObjInfo(fd, ctypes.sizeof(info), ctypes.cast(ia, ctypes.c_void_p).value)
    rc = libc.syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, ctypes.byref(oi), ctypes.sizeof(oi))
    if rc == 0:
        ctypes.memmove(ctypes.byref(info), ia, ctypes.sizeof(info))
        names.append(info.name.decode('ascii', 'ignore'))
    os.close(fd)
pat = os.environ.get("PAT", "").lower()
leak = [n for n in names if pat and pat in n.lower()]
if leak:
    print("LEAK btf_names=" + ",".join(sorted(set(leak))))
    sys.exit(1)
print("OK btf_count=%d" % len(names))
sys.exit(0)
PY
