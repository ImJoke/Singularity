#!/bin/bash
set -u
# Probe: dynamic_debug / tracefs footprints
MODE="${PROBE_MODE:-clean}"
NEEDLE=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
DDBG=/sys/kernel/debug/dynamic_debug/control
TFS=/sys/kernel/debug/tracing/kprobe_events
if [ ! -r "$DDBG" ] && [ ! -r "$TFS" ]; then
  echo "capability=absent tracefs_debugfs"
  exit 3
fi
FOUND=no
if [ -r "$DDBG" ]; then
  if grep -qi "$NEEDLE" "$DDBG" 2>/dev/null; then FOUND=yes; fi
fi
if [ -r "$TFS" ]; then
  if grep -qi "$NEEDLE" "$TFS" 2>/dev/null; then FOUND=yes; fi
fi
if [ "$MODE" = "armed" ]; then
  if [ "$FOUND" = yes ]; then
    echo "leak=trace_footprint"
    exit 1
  fi
  echo "invariant=trace_footprint_hidden"
else
  echo "invariant=trace_footprint_readable"
fi
exit 0
