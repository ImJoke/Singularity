#!/bin/bash
# Diagnostic probe: locate which branch of the marker alternation matches in
# each procfs/sysfs file, and hex-dump the matching lines. Never prints the
# marker literally: branch indices and hex-encoded line bytes only.
set -u
B1=$(printf '\\x6e\\x65\\x74\\x5f\\x63\\x6f\\x72\\x65\\x5f\\x68\\x65\\x6c\\x70\\x65\\x72')
B2=$(printf '\\x73\\x69\\x6e\\x67\\x75\\x6c\\x61\\x72\\x69\\x74\\x79')
B3=$(printf '\\x68\\x35\\x64\\x6a\\x6e\\x64\\x7a\\x69\\x32\\x37')
files="/proc/kallsyms /proc/modules /proc/self/mountinfo /proc/mounts /proc/iomem /proc/vmallocinfo"
for f in $files; do
  [ -r "$f" ] || { echo "unreadable $f"; continue; }
  i=0
  for b in "$B1" "$B2" "$B3"; do
    i=$((i+1))
    n=$(grep -acE -- "$b" "$f" 2>/dev/null || true)
    [ "${n:-0}" -gt 0 ] || continue
    echo "match file=$f branch=$i count=$n"
    grep -aE -- "$b" "$f" 2>/dev/null | head -3 | while IFS= read -r line; do
      printf '%s' "$line" | head -c 160 | od -An -v -tx1 | tr -d ' \n'
      echo
    done
  done
done
echo "diag-done"
exit 0
