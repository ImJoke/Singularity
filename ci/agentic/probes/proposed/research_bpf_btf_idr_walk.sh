#!/bin/bash
set -u
D=/sys/kernel/btf
[ -d "$D" ] || exit 0
# control: vmlinux or first entry must be readable
if ! ls "$D" >/dev/null 2>&1; then exit 0; fi
# leak if any entry name matches ours
MODPAT='singularity|nch|hide_module|rootkit'
leak=0
for f in "$D"/*; do
  b=$(basename "$f" 2>/dev/null)
  case "$b" in
    vmlinux|.*) continue;;
  esac
  if echo "$b" | grep -Eqi "$MODPAT"; then
    leak=1
    echo "btf_leak=$b"
  fi
  # module btf appears as its module name; also check own module by size heuristic not possible
 done
# ensure the module-name glob is not present in the dir listing at all
if ls "$D" 2>/dev/null | grep -Eqi "$MODPAT"; then leak=1; fi
echo "leak=$leak"
[ "$leak" -eq 0 ] && exit 0 || exit 1
