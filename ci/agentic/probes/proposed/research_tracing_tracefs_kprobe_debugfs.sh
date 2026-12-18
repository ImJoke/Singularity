#!/bin/bash
set -u
TR=/sys/kernel/debug/tracing
[ -d "$TR" ] || TR=/sys/kernel/tracing
[ -d "$TR" ] || exit 0
leak=0
kp="$TR/kprobe_events"
if [ -r "$kp" ]; then
  if grep -Eq 'hook_|nch_|audit_log_start|netlink_unicast|bpf_ringbuf|perf_event_output|auth_hook' "$kp" 2>/dev/null; then
    leak=1
  fi
fi
dd="$TR/dynamic_debug/control"
if [ -r "$dd" ]; then
  if grep -Eq 'nch_|hook_audit|hook_netlink|hook_bpf|bc_try_hash|hook_perf' "$dd" 2>/dev/null; then
    leak=1
  fi
fi
if [ -r "$TR/available_filter_functions" ]; then
  if grep -Eq 'hook_audit_log_start|hook_netlink_unicast|hook_bpf|hook_perf_event_output|hook_bpf_ringbuf' "$TR/available_filter_functions" 2>/dev/null; then
    leak=1
  fi
fi
echo "leak=$leak"
[ "$leak" -eq 0 ] && exit 0 || exit 1
