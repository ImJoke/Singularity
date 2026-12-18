#!/bin/bash
# audit netlink suppression probe
set -u
MODE="${PROBE_MODE:-clean}"
OUT=$(mktemp /tmp/auditnl.XXXXXX)
trap 'rm -f "$OUT"' EXIT
python3 - "$OUT" <<'PYEOF'
import socket, struct, sys
out = sys.argv[1]
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_AUDIT)
s.bind((0, 0))
# AUDIT_GET = 2
def nlmsg(t, data, flags=0):
    return struct.pack("IHHII", 16 + len(data), t, flags, 0, 0) + data
s.send(nlmsg(2, b""))
try:
    s.settimeout(2)
    data = s.recv(65536)
    with open(out, "w") as f:
        f.write("reply=%d\n" % len(data))
except socket.timeout:
    with open(out, "w") as f:
        f.write("reply=0\n")
PYEOF
RC=$?
if [ $RC -ne 0 ]; then
  echo "capability=absent netlink_audit"
  exit 3
fi
REPLY=$(grep -oP 'reply=\K[0-9]+' "$OUT")
if [ -z "$REPLY" ] || [ "$REPLY" -eq 0 ]; then
  if [ "$MODE" = armed ]; then
    echo "LEAK audit netlink AUDIT_GET suppressed"
    exit 1
  fi
fi
exit 0
