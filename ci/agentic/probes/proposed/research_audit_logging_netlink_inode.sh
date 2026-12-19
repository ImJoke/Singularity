#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -r /proc/net/netlink ]; then
  echo "capability=absent proc_net_netlink"
  exit 3
fi
# Control: /proc/net/netlink must be readable and contain a header line.
if ! head -n 1 /proc/net/netlink >/dev/null 2>&1; then
  echo "capability=absent proc_net_netlink_unreadable"
  exit 3
fi
PAT=$(printf '\x2e\x63\x61\x63\x68\x65\x5f')
MOD=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')
LEAK=0
# Check for hidden-pattern strings in netlink table (comm/path columns).
if grep -qiE "$PAT|$MOD" /proc/net/netlink 2>/dev/null; then
  LEAK=1
fi
# Check /proc/*/fd for hidden-pattern symlink targets while armed.
if [ "$MODE" = "armed" ]; then
  for d in /proc/[0-9]*/fd; do
    [ -d "$d" ] || continue
    for l in "$d"/*; do
      [ -L "$l" ] || continue
      t=$(readlink "$l" 2>/dev/null) || continue
      case "$t" in
        *"$PAT"*|*"$MOD"*) LEAK=1 ;;
      esac
    done
  done
fi
if [ "$MODE" = "armed" ] && [ "$LEAK" -eq 1 ]; then
  echo "LEAK netlink_inode"
  exit 1
fi
echo "ok netlink_inode mode=$MODE"
exit 0
