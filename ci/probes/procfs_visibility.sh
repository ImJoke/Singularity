#!/bin/bash
# Probe: additional procfs surfaces for module/self-hiding leaks.
set -u
fail=0
leak() { echo "LEAK: $*"; fail=1; }

for f in /proc/kallsyms /proc/vmallocinfo /proc/modules; do
    [ -r "$f" ] || continue
    if grep -Eq 'net_core_helper|singularity|(^|[^[:alnum:]_])nch_|hooks_open|hooks_write|hiding_stat|boot_camouflage' "$f" 2>/dev/null; then
        leak "module fingerprint visible in $f"
    fi
done

if [ -d /sys/module/net_core_helper ] || [ -d /sys/module/singularity ]; then
    leak "module sysfs directory visible"
fi

# /sys/module entries can expose aliases/sections even when module list is hidden.
if ls -1 /sys/module 2>/dev/null | grep -Eq 'net_core_helper|singularity'; then
    leak "module directory listed under /sys/module"
fi

# Check byte counts only for stable filtered patterns; avoid dynamic full dumps.
echo "checked=kallsyms,vmallocinfo,modules,sys_module"
echo "fail=$fail"
exit "$fail"
