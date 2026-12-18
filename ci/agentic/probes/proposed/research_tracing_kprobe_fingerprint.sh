#!/bin/bash
# tracefs/debugfs fingerprint probe
# exit 0 = invariant holds; nonzero = leak; 3 = capability absent
MODE="${PROBE_MODE:-clean}"

HOOK_SYMS='audit_log_start|netlink_unicast|bpf_ringbuf_submit|bpf_map_lookup_elem|perf_event_output|bpf_iter_run_prog|trace_call_bpf|filldir64|vfs_getattr|do_sys_open|__x64_sys_write|security_inode_create'

FILES=""
for base in /sys/kernel/tracing /sys/kernel/debug/tracing; do
  if [ -d "$base" ]; then
    for f in kprobe_events kprobe_profile available_tracers dynamic_debug/control; do
      [ -r "$base/$f" ] && FILES="$FILES $base/$f"
    done
  fi
  [ -d "$base/dynamic_debug" ] && [ -r "$base/dynamic_debug/control" ] && FILES="$FILES $base/dynamic_debug/control"
done
# also plain debugfs dynamic_debug
[ -r /sys/kernel/debug/dynamic_debug/control ] && FILES="$FILES /sys/kernel/debug/dynamic_debug/control"

if [ -z "$FILES" ]; then
  echo "capability=absent tracefs_or_debugfs"
  exit 3
fi

leak=0
for f in $FILES; do
  if grep -Eq "$HOOK_SYMS" "$f" 2>/dev/null; then
    echo "LEAK: hook symbol in $f"
    leak=1
  fi
done

# module fingerprint: any line mentioning a hidden-pattern or module-ish name
# build pattern bytes without piping marker through write hook
PAT=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
for f in $FILES; do
  if grep -Fq "$PAT" "$f" 2>/dev/null; then
    echo "LEAK: module fingerprint in $f"
    leak=1
  fi
done

if [ "$leak" -ne 0 ]; then
  exit 1
fi

# clean mode: also confirm tracefs is functional (non-vacuous)
if [ "$MODE" = "clean" ]; then
  ok=0
  for f in $FILES; do
    [ -s "$f" ] && ok=1
  done
  if [ "$ok" -eq 0 ]; then
    echo "capability=absent tracefs_files_empty"
    exit 3
  fi
fi

exit 0
