#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
pe=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || true)
[ -n "$pe" ] || { echo "capability=absent perf_event_paranoid"; exit 3; }
# Need to open a tracepoint event; perf_event_paranoid >2 blocks.
if [ "$pe" -gt 2 ]; then echo "capability=absent perf_event_paranoid=$pe"; exit 3; fi
# Check available tracepoint files exist.
TP=/sys/kernel/debug/tracing/available_events
[ -r "$TP" ] || { echo "capability=absent tracefs"; exit 3; }
# Build module marker byte pattern via shell printf; no literal marker.
# Check that no available event name includes module-like fingerprints.
# Only look at count/presence deterministically.
if grep -q -i -E 'kmod|singular|nch_|cache_' "$TP" 2>/dev/null; then
  # clean also may have unrelated strings; arm expectation only.
  if [ "$MODE" = "armed" ]; then echo "LEAK tracepoint names expose module fingerprints"; exit 1; fi
fi
echo "tracepoint_table_readable=1"
echo "result=ok"
exit 0
