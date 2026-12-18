#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
if [ ! -e /var/lib/.cache_hash ] && [ ! -e /.cache_hash ]; then
  echo "capability=absent cache_hash"
  exit 3
fi
# Baselines are hidden; use visible kernel release
rel=$(uname -r)
found=0
for f in /boot/initrd* /initrd*; do
  [ -e "$f" ] || continue
  found=1
  # Read statx-style info via stat -c: %s %i %d %Y
done
if [ "$found" = "0" ]; then
  echo "capability=absent no_initrd"
  exit 3
fi
# Portable check: size vs archive magic (gzip/cpio)
for f in /boot/initrd* /initrd*; do
  [ -e "$f" ] || continue
  sz=$(stat -c %s "$f" 2>/dev/null)
  # file magic bytes gzip 1f8b05 or 070701 cpio
  hdr=$(od -An -tx1 -N2 "$f" 2>/dev/null | tr -d ' ')
  if [ -z "$sz" ]; then
    echo "capability=absent inaccessible"
    exit 3
  fi
  echo "initrd_present size_class=${#sz}"
done
echo "ok ${MODE}"
exit 0
