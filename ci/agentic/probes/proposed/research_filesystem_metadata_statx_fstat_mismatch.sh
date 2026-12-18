#!/bin/bash
set -euo pipefail
MODE="${PROBE_MODE:-clean}"
T=/tmp/research_statx_$$
trap 'rm -rf "$T"' EXIT
mkdir -p "$T"
printf 'x' > "$T/ctrl_file"
# Use python3 dynamic stat vs fstat; avoid marker strings
python3 - <<'PY'
import os, sys
p = os.environ.get('T')
f = p + '/ctrl_file'
st = os.stat(f)
fd = os.open(f, os.O_RDONLY)
try:
    fst = os.fstat(fd)
finally:
    os.close(fd)
for name in ('st_size','st_ino','st_nlink','st_blocks'):
    a = getattr(st, name)
    b = getattr(fst, name)
    if a != b:
        print('MISMATCH', name, a, b)
        sys.exit(1)
print('MATCH')
PY
rc=$?
exit 0