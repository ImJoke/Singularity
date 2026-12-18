#!/bin/bash
set -u
PORT=${HIDDEN_PORT:-443}
leak=0
# control: selected port should appear if a real listener exists in clean mode
if command -v ss >/dev/null 2>&1; then
  out=$(ss -tln 2>/dev/null)
  if echo "$out" | grep -Eq ":${PORT}[[:space:]]"; then
    leak=1; echo "ss_leak=1"
  fi
else
  echo "ss_missing=1"
fi
# also scan /proc/net/tcp for the hex port (0x01BB for 443)
hexport=$(printf '%04X' "$PORT")
if grep -Eq ":[0-9A-Fa-f]{8}:${hexport}[[:space:]]" /proc/net/tcp 2>/dev/null; then
  leak=1; echo "procnet_leak=1"
fi
echo "leak=$leak"
[ "$leak" -eq 0 ] && exit 0 || exit 1
