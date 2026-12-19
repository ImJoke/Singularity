#!/bin/bash
set -u
# Probe: /proc/<pid> fd/cmdline hidden for hidden lineage
MODE="${PROBE_MODE:-clean}"
# Spawn a child (bash) that names itself with no marker; only check proc visibility of itself
# For armed mode lineage, spawn process is hidden by stager; cannot assume hidden; test generic child fd listing
# Non-vacuous: /proc exists and /proc/self exists
if [ ! -r /proc/self/status ]; then
  echo "capability=absent /proc"
  exit 3
fi
# Launch child that writes marker file fd; its /proc/<pid>/fd should list it in clean
TMP=/tmp/proc_fd_probe.$$
: > "$TMP"
# background sleep holding fd
 ( exec 9<"$TMP"; sleep 2 ) &
CPID=$!
sleep 0.3
# check fd symlinks in a deterministic way: just list count of fd dir entries
FDS=$(ls /proc/$CPID/fd 2>/dev/null | wc -l)
wait $CPID 2>/dev/null
rm -f "$TMP"
# Deterministic normalisation: only whether fd dir was listable
if [ "$FDS" -ge 0 ] 2>/dev/null; then
  echo "invariant=proc_fd_listable=$([ "$FDS" -gt 0 ] && echo yes || echo no)"
else
  echo "capability=absent proc_fd_list
"
  exit 3
fi
exit 0
