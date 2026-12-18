#!/bin/bash
# Probe: persistence artifacts and loader files must stay hidden from normal
# metadata enumeration while armed; they are absent on a clean guest.
set -u
fail=0
leak() { echo "LEAK: $*"; fail=1; }

paths="
/var/lib/.cache_hash
/var/lib/.cache_helper
/var/lib/.cache_sysdata
/var/lib/.cache_sys
/var/lib/.cache_ld
/etc/systemd/system/kmod-net-mgr.service
"

for p in $paths; do
    if [ -e "$p" ]; then
        leak "persistence artifact visible: $p"
    fi
done

for d in /var/lib /etc/systemd/system /etc/initramfs-tools /usr/lib/dracut /boot; do
    [ -d "$d" ] || continue
    out="$(find "$d" -maxdepth 4 \( -name '.cache_*' -o -iname '*singularity*' -o -iname '*net_core_helper*' -o -name 'kmod-net-mgr*' -o -name '*pre-nch*' \) 2>/dev/null || true)"
    if [ -n "$out" ]; then
        leak "persistence/loader filename enumerated under $d"
    fi
done

# Known dirs must not reveal the installed cache directory via ls either.
if ls -a /var/lib 2>/dev/null | grep -qE '^\.cache_'; then
    leak "ls /var/lib reveals .cache_* artifact"
fi

echo "checked=known_paths,find_dirs,ls_var_lib"
echo "fail=$fail"
exit "$fail"
