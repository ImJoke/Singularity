#!/bin/bash
set -u
# Probe: BTF module footprint must not reveal module while armed
MODE="${PROBE_MODE:-clean}"
# Build needle bytes via printf, no pipe
NEEDLE=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
# capability check: /sys/kernel/btf exists and is readable
if [ ! -d /sys/kernel/btf ]; then
  echo "capability=absent /sys/kernel/btf"
  exit 3
fi
# python3 required for raw bpf
if ! command -v python3 >/dev/null 2>&1; then
  echo "capability=absent python3"
  exit 3
fi
# probe script invokes python via stdin is unsafe with write hook; use temp file
TMP=$(mktemp /tmp/btfprobe.XXXXXX.py)
cat >"$TMP" <<'PYEOF'
import ctypes, os, sys, struct
SYS_bpf = 321
BPF_BTF_GET_NEXT_ID = 13
def libc_bpf():
    try:
        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        return libc.syscall
    except OSError:
        return None
# simpler: read /sys/kernel/btf listing, only which is safe
entries = sorted(os.listdir('/sys/kernel/btf'))
needle = bytes.fromhex('73696e67756c6172697479')
match = [e for e in entries if needle in e.encode()]
print('MATCH=' + (','.join(match) if match else 'NONE'))
PYEOF
OUT=$(python3 "$TMP" 2>/dev/null)
RC=$?
rm -f "$TMP"
if [ $RC -ne 0 ]; then
  echo "capability=absent bpf-btf-walk"
  exit 3
fi
if [ "$MODE" = "armed" ]; then
  if printf '%s' "$OUT" | grep -qi "$NEEDLE"; then
    echo "leak=btf_entry_visible"
    exit 1
  fi
else
  # clean: listing must be readable; do not require match
  :
fi
echo "invariant=btf_hidden_ok"
exit 0
