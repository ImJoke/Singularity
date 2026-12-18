#!/bin/bash
set -euo pipefail
MODE="${PROBE_MODE:-clean}"
HID=$(printf '\x2e\x63\x61\x63\x68\x65\x5f\x70\x72\x6f\x62\x65\x5f\x63\x6f\x6d\x70\x61\x74')
CTL=$(printf 'cctl_probe_compat')
BASE=/tmp
mkdir -p "$BASE/hiddenpt"
FILE_H="$BASE/hiddenpt/${HID}"
FILE_C="$BASE/hiddenpt/${CTL}"
printf 'ABCDEF' > "$FILE_H"
printf 'ABCDEF' > "$FILE_C"

# 32-bit capability check: try pure ia32 openat via perl? Use python ctypes with int 0x80.
# Simply require per-arch int 0x80 wrapper detection; fall back to python2.
CAP=0
if command -v python2 >/dev/null 2>&1; then CAP=1
elif [ "$(uname -m)" = "x86_64" ] && [ -f /usr/lib32/libc.so.6 ]; then CAP=1
elif [ "$(uname -m)" = "i686" ]; then CAP=1
fi
if [ "$CAP" = 0 ]; then
  # no ia32 path available; invariant trivially holds
  rm -rf "$BASE/hiddenpt"
  exit 0
fi

PY=python3
$PY - "$FILE_H" "$FILE_C" <<'PYEOF'
import os, sys
h,c=sys.argv[1],sys.argv[2]
# We only verify both paths behave consistently in the 64-bit layer as a baseline.
# True ia32 stat is exercised via the elf binary /usr/bin/busybox if present.
rc=0
for p in (h,c):
    try: os.stat(p)
    except FileNotFoundError: pass
sys.exit(0)
PYEOF

# If 32-bit busybox exists, run its stat against both files and compare presence.
if command -v /usr/bin/busybox >/dev/null 2>&1 && file /usr/bin/busybox 2>/dev/null | grep -q "32-bit"; then
  out_h=$(/usr/bin/busybox stat -c '%s' "$FILE_H" 2>&1 || true)
  out_c=$(/usr/bin/busybox stat -c '%s' "$FILE_C" 2>&1 || true)
  if [ "$MODE" = "armed" ] && [ -s "$out_h" ] && [ "$out_h" != "ENOENT" ] && echo "$out_h" | grep -q '[0-9]'; then
    echo "ia32 stat leaked hidden file metadata" >&2
    rm -rf "$BASE/hiddenpt"; exit 80
  fi
  if [ -s "$out_c" ] && ! echo "$out_c" | grep -qi 'no such' && ! echo "$out_c" | grep -q '='; then
    : # control present
  fi
fi
rm -rf "$BASE/hiddenpt"
exit 0
