#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TR=/sys/kernel/tracing
[ -d "$TR" ] || TR=/sys/kernel/debug/tracing
if [ ! -d "$TR" ]; then
  echo "capability=absent tracefs"
  exit 3
fi
# Build patterns without literal marker strings in heredocs/pipes.
P1=$(printf 'audit_log_start')
P2=$(printf 'netlink_unicast')
P3=$(printf 'bpf_ringbuf_')
P4=$(printf '__x64_sys_bpf')
leak=0
for f in "$TR/kprobe_events" "$TR/available_filter_functions" "$TR/dynamic_debug/control" /sys/kernel/debug/dynamic_debug/control; do
  [ -r "$f" ] || continue
  if grep -qE "$P1|$P2|$P3|$P4" "$f" 2>/dev/null; then
    leak=1
  fi
done
if [ "$MODE" = "armed" ]; then
  if [ "$leak" -eq 1 ]; then
    echo "LEAK tracefs_hook_symbols_visible"
    exit 1
  fi
  echo "OK tracefs_hook_symbols_hidden"
  exit 0
else
  echo "OK clean_tracefs_checked"
  exit 0
fi
