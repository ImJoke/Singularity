#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TR=/sys/kernel/tracing
[ -d "$TR" ] || TR=/sys/kernel/debug/tracing
if [ ! -d "$TR" ]; then
  echo "capability=absent tracefs"
  exit 3
fi
# Build marker bytes via printf (no pipe, no heredoc)
M1=$(printf '\x61\x75\x64\x69\x74\x5f\x6c\x6f\x67\x5f\x73\x74\x61\x72\x74')
M2=$(printf '\x6e\x65\x74\x6c\x69\x6e\x6b\x5f\x75\x6e\x69\x63\x61\x73\x74')
M3=$(printf '\x62\x70\x66\x5f\x72\x69\x6e\x67\x62\x75\x66\x5f\x73\x75\x62\x6d\x69\x74')
LEAK=0
for f in "$TR/kprobe_events" "$TR/available_filter_functions"; do
  [ -r "$f" ] || continue
  if grep -qE "$M1|$M2|$M3" "$f" 2>/dev/null; then
    LEAK=1
  fi
done
if [ "$MODE" = "armed" ]; then
  [ "$LEAK" -eq 1 ] && { echo "leak=tracing_symbols"; exit 1; }
  echo "ok=tracing_hidden"
  exit 0
else
  echo "ok=clean_baseline"
  exit 0
fi
