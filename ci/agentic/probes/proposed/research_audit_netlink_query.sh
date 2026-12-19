#!/bin/bash
# audit netlink userspace query probe
set -u
MODE="${PROBE_MODE:-clean}"
python3 - <<'PYEOF'
import socket, struct, sys, os
mode = os.environ.get("PROBE_MODE", "clean")
NETLINK_AUDIT = 9
AUDIT_GET = 2
AUDIT_LIST_RULES = 3
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
s.bind((0, 0))
def nlmsg(t, payload=b"", flags=0):
    return struct.pack("IHHII", 16 + len(payload), t, flags, 0, 0) + payload
# AUDIT_GET: status query
s.sendto(nlmsg(AUDIT_GET), (0, 0))
s.settimeout(2)
try:
    data = s.recv(4096)
except socket.timeout:
    print("LEAK: audit netlink AUDIT_GET timeout (reply suppressed)")
    sys.exit(1)
if len(data) < 16:
    print("LEAK: audit netlink AUDIT_GET short reply")
    sys.exit(1)
# AUDIT_LIST_RULES: rule enumeration
s.sendto(nlmsg(AUDIT_LIST_RULES, flags=0x1), (0, 0))
try:
    data2 = s.recv(4096)
except socket.timeout:
    print("LEAK: audit netlink AUDIT_LIST_RULES timeout")
    sys.exit(1)
# armed: reply must not contain module fingerprint bytes
if mode == "armed":
    marker = bytes.fromhex("73696e67756c61726974")
    if marker in data or marker in data2:
        print("LEAK: audit netlink reply contains module fingerprint")
        sys.exit(1)
s.close()
PYEOF
rc=$?
exit $rc
