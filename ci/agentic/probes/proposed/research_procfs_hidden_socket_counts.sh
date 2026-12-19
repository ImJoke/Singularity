#!/bin/bash
set -u
command -v python3 >/dev/null 2>&1 || { echo 'capability=absent python3'; exit 3; }
[ -n "${PROBE_MODE:-}" ] || { echo 'capability=absent PROBE_MODE'; exit 3; }
python3 - <<'PYEOF'
import os, sys, re
mode = os.environ.get('PROBE_MODE','')
try:
    ss = open('/proc/net/sockstat').read()
except OSError:
    print('capability=absent proc_net_sockstat'); sys.exit(3)
m = re.search(r'TCP:\s*inuse\s+(\d+)', ss)
if not m:
    print('capability=absent sockstat_no_tcp'); sys.exit(3)
inuse = int(m.group(1))
try:
    rows = sum(1 for l in open('/proc/net/tcp').readlines()[1:] if l.strip())
except OSError:
    print('capability=absent proc_net_tcp'); sys.exit(3)
delta = inuse - rows
# Clean: delta ~ 0 or known noise; armed: hidden listen sockets inflate inuse
# We report but only assert 'leak' if armed delta > 0 (hidden sockets visible in count)
if mode == 'armed' and delta > 0:
    print('leak=sockstat_tcp_inuse_exceeds_rows delta=%d' % delta)
    sys.exit(1)
print('sockstat_inuse_minus_rows=%d' % delta)
sys.exit(0)
PYEOF
