#!/bin/bash
# sock_diag honesty probe: control socket must appear in inet_diag dump.
# Marker bytes built via printf, never literal.
set -u
if [ "${PROBE_MODE:-clean}" = "unset" ]; then echo "PROBE_MODE unset"; exit 3; fi
command -v python3 >/dev/null 2>&1 || { echo "capability=absent python3"; exit 3; }

python3 - <<'PY'
import os, socket, struct, sys

RLM = bytes.fromhex('3738322d64696167')
NLMSG_DONE = 3
SOCK_DIAG_BY_FAMILY = 20
INET_DIAG_INFO = 2

def send_inet_diag():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_SOCK_DIAG)
    s.bind((0, 0))
    req = struct.pack('=BBH', SOCK_DIAG_BY_FAMILY, 0, 0)
    # inet_diag_req header: family, protocol, ext, pad, state, timer, rsv
    hdr = struct.pack('=BBBBBBB', 0, 0, 0, 0, 0, 0, 0)
    payload = hdr + struct.pack('=iii', 0, 0, 0) + struct.pack('=II', 0, 0)
    body = payload
    nlh = struct.pack('=IHHII', 16+len(body), SOCK_DIAG_BY_FAMILY, 0, 0, 0)
    s.send(nlh + body)
    out = b''
    while True:
        data = s.recv(65536)
        out += data
        if len(data) < 16:
            break
        if data[type(data) == bytes]:
            break
    s.close()
    return out

# Create a control listening socket bound to a high port on loopback.
ctl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ctl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ctl.bind(('127.0.0.1', 0))
ctl.listen(1)
ctl_port = ctl.getsockname()[1]
blob = send_inet_diag()
# inet_diag msg contains struct inet_diag_msg (72 bytes) after nlmsghdr+inet_diag_req
found = False
import re
pat = re.compile(b'.')
# search for control port in network byte order inside replies
be = struct.pack('!H', ctl_port)
if be in blob:
    found = True
if not found:
    print('control port not in inet_diag dump')
    ctl.close()
    sys.exit(1)
ctl.close()
print('inet_diag control socket visible')
sys.exit(0)
PY
rc=$?
exit $rc