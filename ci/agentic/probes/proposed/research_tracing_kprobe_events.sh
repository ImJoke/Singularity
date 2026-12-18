#!/bin/bash
# research_tracing_kprobe_events: kprobe on hooked symbols must not leak module frames.
# exit 0 invariant holds; nonzero leak; 3 capability absent.
set -u
MODE="${PROBE_MODE:-clean}"
TR=/sys/kernel/tracing
[ -d "$TR" ] || TR=/sys/kernel/debug/tracing
if [ ! -d "$TR" ] || [ ! -w "$TR/kprobe_events" ]; then
  echo "capability=absent tracefs kprobe_events"
  exit 3
fi
SYM=audit_log_start
if ! grep -qw "$SYM" "$TR/available_filter_functions" 2>/dev/null; then
  echo "capability=absent symbol $SYM"
  exit 3
fi
D=$(mktemp -d /tmp/kp.XXXXXX) || exit 1
trap 'rm -rf "$D"' EXIT
: > "$TR/trace"
echo "p:rchp $SYM" > "$TR/kprobe_events" 2>/dev/null || { echo "capability=absent kprobe register"; exit 3; }
echo 1 > "$TR/events/kprobes/rchp/enable"
# trigger audit activity: write to a file (audit syscall events)
head -c 100 /dev/urandom > "$D/f"
sleep 1
cat "$TR/trace_pipe" > "$D/trace" 2>/dev/null
cat "$TR/trace" >> "$D/trace" 2>/dev/null
echo 0 > "$TR/events/kprobes/rchp/enable"
echo "p:rchp $SYM" > "$TR/kprobe_events"
if grep -qiE 'finit_module|init_module' "$D/trace"; then
  echo "LEAK kprobe trace contains module load symbols"
  exit 1
fi
exit 0
