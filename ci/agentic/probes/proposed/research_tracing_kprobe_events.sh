#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
MARKER=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
TRACE=/sys/kernel/tracing
[ -d "$TRACE" ] || TRACE=/sys/kernel/debug/tracing
if [ ! -d "$TRACE" ]; then
  echo "capability=absent tracefs"
  exit 3
fi
LEAK=0
for f in "$TRACE/kprobe_events" "$TRACE/available_filter_functions" "$TRACE/dynamic_debug/control"; do
  if [ -r "$f" ]; then
    if grep -qi "$MARKER" "$f" 2>/dev/null; then
      echo "LEAK tracefs:$f"
      LEAK=1
    fi
  fi
done
if [ "$MODE" = "armed" ] && [ "$LEAK" -ne 0 ]; then
  exit 1
fi
echo "ok $MODE"
exit 0
