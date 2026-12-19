#!/bin/bash
set -u
# Tracefs/kprobe footprint probe. Deterministic stdout: only counts, no paths with dynamic data.
TF=''
for c in /sys/kernel/tracing /sys/kernel/debug/tracing; do
  if [ -d "$c" ] && [ -r "$c" ]; then TF="$c"; break; fi
done
if [ -z "$TF" ]; then
  echo 'capability=absent tracefs'
  exit 3
fi
if [ -z "${PROBE_MODE:-}" ]; then echo 'capability=absent PROBE_MODE'; exit 3; fi
# Build hidden-pattern matcher using shell printf (no pipe with marker literals)
PAT1=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
# scan tracefs kprobe_events, uprobe_events, dynamic_debug if exist
HITS=0
CHECKED=0
for f in "$TF/kprobe_events" "$TF/uprobe_events" "$TF/available_filter_functions" "$TF/enabled_functions" "$TF/dynamic_events"; do
  if [ -r "$f" ]; then
    CHECKED=$((CHECKED + 1))
    if grep -i -q -e "$PAT1" "$f" 2>/dev/null; then
      HITS=$((HITS + 1))
    fi
  fi
done
if [ "$CHECKED" -eq 0 ]; then
  echo 'capability=absent tracefs_files_unreadable'
  exit 3
fi
if [ "$HITS" -gt 0 ]; then
  if [ "${PROBE_MODE}" = 'armed' ]; then
    echo "leak=tracefs_pattern_hits=$HITS"
    exit 1
  else
    # On clean, pattern in tracefs would be unexpected unless module pre-exists; proceed
    echo "leak=tracefs_pattern_hits=$HITS"
    exit 1
  fi
fi
echo "tracefs_checked=$CHECKED tracefs_hits=$HITS"
exit 0
