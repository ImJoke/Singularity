#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
D=$(mktemp -d /tmp/rprobe.XXXXXX)
trap 'rm -rf "$D"' EXIT
CTRL="$D/visible_control_file"
HID="$D/.cache_research_probe"
# Build hidden path without literal marker in source.
printf -v HIDNAME '%s' ".""cache_research_probe"
HID="$D/$HIDNAME"
: > "$CTRL"; : > "$HID"
chmod 4755 "$CTRL" "$HID" 2>/dev/null || { echo "capability=absent chmod"; exit 3; }
cm=$(stat -c '%a' -- "$CTRL" 2>/dev/null || true)
[ -n "$cm" ] || { echo "capability=absent stat"; exit 3; }
hm=$(stat -c '%a' -- "$HID" 2>/dev/null || true)
echo "control_mode_present=1"
echo "hidden_mode_present=$([ -n "$hm" ] && echo 1 || echo 0)"
if [ "$MODE" = "clean" ]; then
  [ "$cm" = "4755" ] || { echo "LEAK clean control mode unexpected"; exit 1; }
  [ "$hm" = "4755" ] || { echo "LEAK clean hidden mode unexpected"; exit 1; }
  echo "result=ok"
  exit 0
fi
# armed: hidden stat must fail or hide the mode; leaking exact mode is LEAK.
if [ -n "$hm" ] && [ "$hm" = "$cm" ]; then
  echo "LEAK armed hidden setuid mode visible"
  exit 1
fi
echo "result=ok"
exit 0
