#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
MARKER=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
# Check audit netlink availability
if ! python3 - <<'PY' 2>/dev/null
import socket
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
s.close()
PY
then
  echo "capability=absent netlink_audit"
  exit 3
fi
# Read audit log file if present (deterministic grep)
if [ -r /var/log/audit/audit.log ]; then
  if grep -qi "$MARKER" /var/log/audit/audit.log 2>/dev/null; then
    if [ "$MODE" = "armed" ]; then
      echo "LEAK audit_log_marker"
      exit 1
    fi
  fi
fi
# Check dmesg for module banner
if dmesg 2>/dev/null | grep -qi "$MARKER"; then
  if [ "$MODE" = "armed" ]; then
    echo "LEAK dmesg_marker"
    exit 1
  fi
fi
echo "ok $MODE"
exit 0
