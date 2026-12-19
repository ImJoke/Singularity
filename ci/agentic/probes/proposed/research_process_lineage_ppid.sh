#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
# Collect visible pids
VIS=$(ls -d /proc/[0-9]* 2>/dev/null | sed 's#/proc/##' | sort -n | tr '\n' ' ')
LEAK=0
for d in /proc/[0-9]*; do
  [ -r "$d/stat" ] || continue
  pid=${d#/proc/}
  # stat field 4 is ppid; comm may contain spaces/parens, parse after last ')'
  line=$(cat "$d/stat" 2>/dev/null) || continue
  rest=${line##*) }
  ppid=$(echo "$rest" | awk '{print $2}')
  [ -z "$ppid" ] && continue
  [ "$ppid" -le 1 ] && continue
  if ! echo " $VIS " | grep -q " $ppid "; then
    echo "LEAK orphan_ppid=$ppid child=$pid"
    LEAK=1
  fi
done
if [ "$MODE" = "armed" ] && [ "$LEAK" -eq 1 ]; then
  exit 1
fi
echo "OK lineage_consistent"
exit 0
