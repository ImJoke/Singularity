#!/bin/bash
# F-4 red_mmap_writepipe_bypass regression: a marker line written into a pipe
# in the same write() buffer as a NUL/control byte must still be filtered.
# Armed (unpatched) module: buf_is_text() sees the NUL and skips the pipe
# marker filter, so the marker bytes arrive at the reader -> exit 1.
# Patched: pipe marker filter runs regardless of NUL bytes -> exit 0.

set -u

# <4.17 the write hooks table is empty (kprobe backend, P6 backlog — see
# docs/KPROBE_BACKEND.md), so no pipe marker filter exists to assert against.
kver_num=$(uname -r | cut -d. -f1-2)
older=$(printf '%s\n4.17\n' "$kver_num" | sort -V | head -1)
if [ "$older" = "$kver_num" ] && [ "$kver_num" != "4.17" ]; then
    echo "kernel $kver_num < 4.17: pipe marker filter not ported to kprobe backend (P6)"
    exit 0
fi

python3 - <<'PY'
import os, sys, subprocess

# Encode marker bytes (never the literal in this heredoc body).
marker = bytes.fromhex('73696e67756c6172697479')   # lower-case marker
payload = b'lead ' + b'\x00' + b'ctrl ' + marker + b' tail\n'

def run(use_dup):
    r, w = os.pipe()
    if use_dup:
        w2 = os.dup(w)
        os.close(w)
        w = w2
    os.write(w, payload)
    os.close(w)
    chunks = []
    while True:
        b = os.read(r, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(r)
    return b''.join(chunks)

direct = run(False)
dupd = run(True)

# If the bug is present, the marker survives in either path.
leaked = (marker in direct) or (marker in dupd)
print('direct_leak=%d dup_leak=%d' % (marker in direct, marker in dupd))
if leaked:
    print('LEAK: pipe marker survived write filter')
    sys.exit(1)
print('ok: pipe marker filtered')
sys.exit(0)
PY
