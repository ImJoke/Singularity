#!/bin/bash
set -euo pipefail
MODE="${PROBE_MODE:-clean}"
# Count raw kernel ring sequence numbers without reading content
KA=/dev/kmsg
if [ ! -r "$KA" ]; then
  echo capability=absent dev_kmsg_unreadable
  exit 3
fi
# Read only first 2 bytes of seq? Use dd to get count of records bounded to 64
recs=0
while read -r _line 2>/dev/null; do
  recs=$((recs+1))
  [ $recs -ge 64 ] && break
done < <(dd if="$KA" bs=4096 count=1 status=none 2>/dev/null | tr -d '\000')
# Count filtered dmesg lines
dlines=0
if command -v dmesg >/dev/null 2>&1; then
  dlines=$(dmesg 2>/dev/null | wc -l)
else
  echo capability=absent dmesg_missing
  exit 3
fi
# Clean behavior: no positive gap assumption. Armed: dmesg should not be shorter than raw record window arbitrarily.
# We only flag gross hole: ring shows >2 records and dmesg count == 0 while armed.
if [ "$MODE" = armed ] && [ "$recs" -gt 2 ] && [ "$dlines" -eq 0 ]; then
  echo LEAK dmesg_filtered_completely while_kmsg_records=$recs
  exit 1
fi
echo OK mode=$MODE recs_class=$([ $recs -gt 2 ] && echo many || echo few)
exit 0