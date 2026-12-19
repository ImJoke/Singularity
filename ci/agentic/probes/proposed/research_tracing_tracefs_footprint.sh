#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TRACE=/sys/kernel/tracing
DBG=/sys/kernel/debug
if [ ! -r "$TRACE/kprobe_events" ] && [ ! -r "$DBG/dynamic_debug/control" ]; then
  echo "capability=absent tracefs_or_dynamic_debug"
  exit 3
fi
# Build hidden pattern bytes without piping marker text through the armed write hook.
PAT=$(printf '\x2e\x63\x61\x63\x68\x65\x5f')
MOD=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
LEAK=0
if [ -r "$TRACE/kprobe_events" ]; then
  if grep -qiE "$PAT|$MOD" "$TRACE/kprobe_events" 2>/dev/null; then LEAK=1; fi
  # control: file must be readable and non-empty or at least readable
  if ! head -c 1 "$TRACE/kprobe_events" >/dev/null 2>&1; then
    echo "capability=absent kprobe_events_unreadable"
    exit 3
  fi
fi
if [ -r "$DBG/dynamic_debug/control" ]; then
  if grep -qiE "$PAT|$MOD" "$DBG/dynamic_debug/control" 2>/dev/null; then LEAK=1; fi
  if ! head -c 1 "$DBG/dynamic_debug/control" >/dev/null 2>&1; then
    echo "capability=absent dynamic_debug_unreadable"
    exit 3
  fi
fi
if [ "$MODE" = "armed" ] && [ "$LEAK" -eq 1 ]; then
  echo "LEAK tracefs_footprint"
  exit 1
fi
echo "ok tracefs_footprint mode=$MODE"
exit 0
