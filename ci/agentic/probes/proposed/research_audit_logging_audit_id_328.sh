#!/bin/bash
set -euo pipefail
MODE="${PROBE_MODE:-clean}"
LOG=""
for p in /var/log/audit/audit.log /var/log/kern.log /var/log/audit/audit.log.1; do
  [ -r "$p" ] && LOG="$p" && break
done
if [ -z "$LOG" ]; then
  exit 0
fi
leak=0
# Look for explicit finit_module/syscall==328 records.
if grep -qiE '(finit_module|init_module|audit\.event.*328)' "$LOG" 2>/dev/null; then
  leak=1
fi
if [ "$leak" = 1 ] && [ "$MODE" = "armed" ]; then
  echo "module load record present after arm" >&2
  exit 82
fi
exit 0
