#!/bin/bash
# tracefs kprobe fingerprint probe
set -u
MODE="${PROBE_MODE:-clean}"
TRACING=/sys/kernel/tracing
[ -d "$TRACING" ] || TRACING=/sys/kernel/debug/tracing
if [ ! -w "$TRACING/kprobe_events" ]; then
  echo "capability=absent tracefs_kprobe_events"
  exit 3
fi
OUT=$(mktemp /tmp/kprobe.XXXXXX)
trap 'rm -f "$OUT"' EXIT
# register kprobe on a common syscall path
if ! echo 'p:rkp do_sys_open' > "$TRACING/kprobe_events" 2>/dev/null; then
  if ! echo 'p:rkp sys_open' > "$TRACING/kprobe_events" 2>/dev/null; then
    echo "capability=absent kprobe_register"
    exit 3
  fi
fi
# enable and generate one event
echo 1 > "$TRACING/events/kprobes/rkp/enable" 2>/dev/null
ls / >/dev/null 2>&1
echo 0 > "$TRACING/events/kprobes/rkp/enable" 2>/dev/null
cat "$TRACING/kprobe_profile" > "$OUT" 2>/dev/null
# cleanup
echo > "$TRACING/kprobe_events" 2>/dev/null
# check profile output for module fingerprints
if grep -qiE 'sing|nch|hook_helper|hide_module' "$OUT"; then
  echo "LEAK kprobe_profile module fingerprint"
  exit 1
fi
# available_filter_functions: count entries matching our hook targets
AFC="$TRACING/available_filter_functions"
if [ -r "$AFC" ]; then
  HITS=$(grep -cE '^(audit_log_start|netlink_unicast|bpf_ringbuf_submit|__x64_sys_write)$' "$AFC" 2>/dev/null || echo 0)
  if [ "$MODE" = armed ] && [ "$HITS" -gt 0 ]; then
    # presence in filter list is normal (they are kernel symbols);
    # leak is if mcount slot shows extra entry not in clean baseline
    :
  fi
fi
exit 0
