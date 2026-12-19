#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
INITRD=""
for p in /boot/initrd.img-* /boot/initramfs-* /initrd.img; do
  [ -f "$p" ] && INITRD="$p" && break
done
if [ -z "$INITRD" ]; then
  echo "capability=absent initrd"
  exit 3
fi
BASE=""
for b in /var/lib/.cache_hash /.cache_hash; do
  [ -r "$b" ] && BASE="$b" && break
done
if [ -z "$BASE" ]; then
  echo "capability=absent baseline_hash"
  exit 3
fi
# Compute hash with a non-matching comm (python3 hashlib) to bypass comm-based subst.
real=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$INITRD" 2>/dev/null)
base=$(awk '{print $1}' "$BASE" 2>/dev/null)
if [ -z "$real" ] || [ -z "$base" ]; then
  echo "capability=absent hash_compute"
  exit 3
fi
if [ "$MODE" = "armed" ]; then
  if [ "$real" != "$base" ]; then
    echo "LEAK initrd_hash_delta"
    exit 1
  fi
  echo "OK initrd_hash_camouflaged"
  exit 0
else
  echo "OK clean_hash_checked"
  exit 0
fi
