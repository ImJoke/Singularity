#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -r /proc/meminfo ]; then
  echo "capability=absent procfs"
  exit 3
fi
# count tasks with comm exactly kworker/u16:0
count=0
for d in /proc/[0-9]*; do
  [ -r "$d/comm" ] || continue
  c=$(head -c 64 "$d/comm" 2>/dev/null)
  if [ "$c" = "kworker/u16:0" ]; then
    count=$((count+1))
  fi
done
# In a normal system at most one kthread per login/u16 slot; duplicate >1 indicates hidden clone
if [ "$MODE" = "armed" ]; then
  if [ "$count" -gt 1 ]; then
    echo "leak kworker/u16:0 duplicate count=$count"
    exit 1
  fi
  echo "ok armed kworker_u16:0 count=$count"
  exit 0
fi
if [ "$count" -gt 1 ]; then
  echo "leak kworker/u16:0 duplicate count=$count"
  exit 1
fi
echo "ok clean count=$count"
exit 0
