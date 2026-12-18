#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TMP=/tmp/.cache_lockprobe_$$
CTRL=/tmp/ctrl_lockprobe_$$
trap 'rm -f "$TMP" "$CTRL"' EXIT
# Create control file (non-hidden name)
: > "$CTRL" || { echo "capability=absent tmpwrite"; exit 3; }
# Create hidden-pattern file; armed may deny O_CREAT on existing, but new name should succeed
: > "$TMP" 2>/dev/null || true
# Hold locks via python3
python3 - "$TMP" "$CTRL" <<'PY' &
import fcntl, sys, time, os
for p in sys.argv[1:]:
    try:
        fd = os.open(p, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except Exception:
        pass
time.sleep(3)
PY
LPID=$!
sleep 1
# Check /proc/locks for control inode presence
CTRL_INO=$(stat -c %i "$CTRL" 2>/dev/null || echo 0)
TMP_INO=$(stat -c %i "$TMP" 2>/dev/null || echo 0)
CTRL_SEEN=0
TMP_SEEN=0
if [ "$CTRL_INO" != "0" ] && grep -q ":$CTRL_INO " /proc/locks 2>/dev/null; then CTRL_SEEN=1; fi
if [ "$TMP_INO" != "0" ] && grep -q ":$TMP_INO " /proc/locks 2>/dev/null; then TMP_SEEN=1; fi
wait $LPID 2>/dev/null
if [ "$MODE" = "armed" ]; then
  if [ "$TMP_SEEN" -eq 1 ]; then
    echo "leak=proc_locks_hidden_inode"
    exit 1
  fi
  echo "ok=proc_locks_hidden"
  exit 0
else
  echo "ok=clean_baseline"
  exit 0
fi
