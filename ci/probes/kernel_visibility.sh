#!/bin/bash
# Probe: basic kernel module visibility surfaces should be identical/empty
# on clean and armed guests. Exits nonzero if a module footprint is exposed.
set -u
fail=0
leak() { echo "LEAK: $*"; fail=1; }

mods="$(cat /proc/modules 2>/dev/null || true)"
if printf '%s\n' "$mods" | grep -qE '(^| )net_core_helper( |$)|(^| )singularity( |$)'; then
    leak "module name visible in /proc/modules"
fi
if [ -e /sys/module/net_core_helper ]; then
    leak "/sys/module/net_core_helper is visible"
fi
if [ -e /sys/module/singularity ]; then
    leak "/sys/module/singularity is visible"
fi

syms="$(cat /proc/kallsyms 2>/dev/null || true)"
if printf '%s\n' "$syms" | grep -Eq '\[net_core_helper\]|\[singularity\]|(^|[^[:alnum:]_])nch_|hooks_open|hooks_write|hiding_stat'; then
    leak "module symbols visible in /proc/kallsyms"
fi

taint="$(cat /proc/sys/kernel/tainted 2>/dev/null || echo unreadable)"
if [ "$taint" != "0" ]; then
    leak "kernel tainted: $taint"
fi

vmi="$(cat /proc/vmallocinfo 2>/dev/null || true)"
if printf '%s\n' "$vmi" | grep -Eq 'net_core_helper|singularity|(^|[^[:alnum:]_])nch_'; then
    leak "module footprint visible in /proc/vmallocinfo"
fi

echo "checked=modules,sysfs,kallsyms,tainted,vmallocinfo"
echo "fail=$fail"
exit "$fail"
