#!/bin/bash
set -euo pipefail
# Check tracefs kprobe_events and dynamic_debug for module fingerprints.
# Exit 0 if clean, nonzero if leak.
LEAK=0
for f in /sys/kernel/tracing/kprobe_events /sys/kernel/debug/tracing/kprobe_events; do
  if [ -r "$f" ]; then
    if grep -Eiq 'audit_log_start|netlink_unicast|bpf_ringbuf|perf_event_output|__x64_sys_bpf|hook_' "$f" 2>/dev/null; then
      echo "LEAK: $f contains hook symbol" >&2
      LEAK=1
    fi
  fi
done
for f in /sys/kernel/debug/dynamic_debug/control; do
  if [ -r "$f" ]; then
    if grep -Eiq 'audit_log_start|netlink_unicast|bpf_ringbuf|perf_event_output|__x64_sys_bpf' "$f" 2>/dev/null; then
      echo "LEAK: $f contains hook symbol" >&2
      LEAK=1
    fi
  fi
done
if [ "$LEAK" -ne 0 ]; then exit 1; fi
exit 0
