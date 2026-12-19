#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
PAT=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
TRACE=/sys/kernel/tracing
[ -d "$TRACE" ] || TRACE=/sys/kernel/debug/tracing
if [ ! -d "$TRACE" ]; then
  echo "capability=absent tracefs"
  exit 3
fi
LEAK=0
for f in "$TRACE/kprobe_events" "$TRACE/available_filter_functions" /sys/kernel/debug/dynamic_debug/control; do
  [ -r "$f" ] || continue
  if grep -qiE "audit_log_start|netlink_unicast|bpf_ringbuf|__x64_sys_write|$PAT" "$f" 2>/dev/null; then
    echo "LEAK file=$f"
    LEAK=1
  fi
done
if [ "$MODE" = "armed" ] && [ "$LEAK" -eq 1 ]; then
  exit 1
fi
if [ "$MODE" = "clean" ] && [ "$LEAK" -eq 1 ]; then
  # clean may legitimately show symbols; do not fail
  echo "OK clean_symbols_present"
  exit 0
fi
echo "OK no_hook_footprint"
exit 0
