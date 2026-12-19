#!/bin/bash
# kprobe_events must not expose module-registered probes while armed.
MODE="${PROBE_MODE:-clean}"
KPROBE_EVENTS=""
for p in /sys/kernel/tracing/kprobe_events /sys/kernel/debug/tracing/kprobe_events; do
  if [ -r "$p" ]; then KPROBE_EVENTS="$p"; break; fi
 done
KP_LIST=""
for p in /sys/kernel/debug/kprobes/list /sys/kernel/tracing/kprobe_list; do
  if [ -r "$p" ]; then KP_LIST="$p"; break; fi
 done
ENABLED_FN=""
for p in /sys/kernel/tracing/enabled_functions /sys/kernel/debug/tracing/enabled_functions; do
  if [ -r "$p" ]; then ENABLED_FN="$p"; break; fi
 done
if [ -z "$KPROBE_EVENTS" ] && [ -z "$KP_LIST" ] && [ -z "$ENABLED_FN" ]; then
  echo "capability=absent tracefs_kprobes"
  exit 3
fi
# Hook symbol names the module registers kprobes/ftrace on. Built via printf
# to avoid any heredoc/piped marker handling; these are kernel symbol names,
# not the armed-filtered marker.
SYM1=$(printf 'audit_log_start')
SYM2=$(printf 'netlink_unicast')
leak=0
for f in "$KPROBE_EVENTS" "$KP_LIST" "$ENABLED_FN"; do
  [ -n "$f" ] || continue
  if grep -qE "${SYM1}|${SYM2}" "$f" 2>/dev/null; then
    leak=1
  fi
done
if [ "$MODE" = "armed" ]; then
  if [ "$leak" -ne 0 ]; then
    echo "LEAK tracefs shows module probe symbols"
    exit 1
  fi
  echo "PASS tracefs clean of module probe symbols"
  exit 0
fi
# clean: module not loaded, symbols must not be listed either
if [ "$leak" -ne 0 ]; then
  echo "FAIL clean tracefs unexpectedly lists probe symbols"
  exit 1
fi
exit 0
