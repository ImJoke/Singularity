#!/bin/bash
set -euo pipefail
# Check audit log for module-load records mentioning hidden patterns.
# On clean, a test module load should produce an audit record; on armed, it should be suppressed.
# We cannot load a module without root and a module file, so we check for absence of records
# mentioning the implant module name or 'finit_module' in audit logs.
LEAK=0
for f in /var/log/audit/audit.log /var/log/kern.log /var/log/syslog; do
  if [ -r "$f" ]; then
    if grep -Eiq 'finit_module|init_module' "$f" 2>/dev/null; then
      # Check if the record mentions a hidden pattern
      if grep -Eiq 'finit_module|init_module' "$f" 2>/dev/null | grep -Eiq 'nch|cache|kmod'; then
        echo "LEAK: $f contains module-load record with hidden pattern" >&2
        LEAK=1
      fi
    fi
  fi
done
# Also check dmesg for module load messages
if dmesg 2>/dev/null | grep -Eiq 'finit_module|init_module' | grep -Eiq 'nch|cache|kmod'; then
  echo "LEAK: dmesg contains module-load record with hidden pattern" >&2
  LEAK=1
fi
if [ "$LEAK" -ne 0 ]; then exit 1; fi
exit 0
