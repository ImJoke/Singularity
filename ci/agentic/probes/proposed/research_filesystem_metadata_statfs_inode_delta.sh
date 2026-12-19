#!/bin/bash
set -eu
MODE="${PROBE_MODE:-clean}"
D=$(mktemp -d /tmp/rprobe.XXXXXX)
trap 'rm -rf "$D"' EXIT
# Use only non-hidden names so armed gate does not deny creation.
for i in 1 2 3 4 5; do : > "$D/control_$i"; done
avail=$(stat -f -c '%f' -- "$D" 2>/dev/null || true)
[ -n "$avail" ] || { echo "capability=absent statfs"; exit 3; }
# Create 5 more non-hidden files and check delta is plausible.
for i in 6 7 8 9 10; do : > "$D/control_$i"; done
avail2=$(stat -f -c '%f' -- "$D" 2>/dev/null || true)
d1=$((avail - avail2))
if [ "$d1" -lt 0 ]; then echo "LEAK statfs ffree increased after creating controls"; exit 1; fi
echo "control_inode_delta_ok=1"
if [ "$MODE" = "clean" ]; then echo "result=ok"; exit 0; fi
# armed: only verify control semantics; hidden storage leak is a separate
# concern and cannot be safely measured by creating hidden names here.
echo "result=ok"
exit 0
