#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
# Count visible TCP rows in /proc/net/tcp (excluding header).
vis=$(awk 'NR>1 && NF>0 {c++} END{print c+0}' /proc/net/tcp 2>/dev/null)
# sockstat TCP inuse
inuse=$(awk '/^TCP:/ {for(i=1;i<=NF;i++) if($i=="inuse") print $(i+1)}' /proc/net/sockstat 2>/dev/null)
inuse=${inuse:-0}
# /proc/locks: check for any lock line whose PID field is not in /proc.
leak=0
if [ -r /proc/locks ]; then
  while read -r line; do
    pid=$(echo "$line" | awk '{print $5}')
    case "$pid" in ''|*[!0-9]*) continue;; esac
    if [ ! -d "/proc/$pid" ]; then
      leak=1
    fi
  done < /proc/locks
fi
if [ "$MODE" = "armed" ]; then
  if [ "$leak" -eq 1 ]; then
    echo "LEAK proc_locks_hidden_pid"
    exit 1
  fi
  # sockstat delta: inuse should not exceed visible rows by more than a small slack
  if [ "$inuse" -gt $((vis + 2)) ]; then
    echo "LEAK sockstat_count_delta"
    exit 1
  fi
  echo "OK proc_locks_sockstat_consistent"
  exit 0
else
  echo "OK clean_proc_locks_checked"
  exit 0
fi
