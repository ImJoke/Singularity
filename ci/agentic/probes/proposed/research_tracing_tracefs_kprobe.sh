#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -d /sys/kernel/tracing ] && [ ! -d /sys/kernel/debug/tracing ]; then echo "capability=absent tracefs"; exit 3; fi
T=/sys/kernel/tracing
[ -d "$T" ] || T=/sys/kernel/debug/tracing
if [ ! -r "$T/kprobe_events" ]; then echo "capability=absent kprobe_events"; exit 3; fi
# build pattern bytes without literal marker
PAT=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
if grep -qiE "$PAT" "$T/kprobe_events" 2>/dev/null; then
  echo "LEAK kprobe_events_hidden_name"
  exit 1
fi
if [ -r /sys/kernel/debug/dynamic_debug/control ]; then
  if grep -qiE "$PAT" /sys/kernel/debug/dynamic_debug/control 2>/dev/null; then
    echo "LEAK dynamic_debug_hidden_name"
    exit 1
  fi
fi
echo "tracefs_clean"
exit 0
