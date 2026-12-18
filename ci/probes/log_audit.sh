#!/bin/bash
# Probe: kernel logs, taint and audit logs must not expose module fingerprints.
set -u
fail=0
leak() { echo "LEAK: $*"; fail=1; }
pat='net_core_helper|singularity|(^|[^[:alnum:]_])nch_|hooks_write|hiding_stat|boot_camouflage|kmod-net-mgr'

taint="$(cat /proc/sys/kernel/tainted 2>/dev/null || echo unreadable)"
[ "$taint" = "0" ] || leak "kernel tainted: $taint"

if command -v dmesg >/dev/null 2>&1; then
    hits="$(dmesg 2>/dev/null | grep -Ec "$pat" || true)"
    [ "${hits:-0}" = "0" ] || leak "module fingerprint visible in dmesg ($hits lines)"
fi

if command -v journalctl >/dev/null 2>&1; then
    hits="$(journalctl -k --no-pager 2>/dev/null | grep -Ec "$pat" || true)"
    [ "${hits:-0}" = "0" ] || leak "module fingerprint visible in journalctl -k ($hits lines)"
fi

for f in /var/log/audit/audit.log /var/log/kern.log /var/log/syslog; do
    if [ -r "$f" ]; then
        hits="$(grep -Ec "$pat" "$f" 2>/dev/null || true)"
        [ "${hits:-0}" = "0" ] || leak "module fingerprint visible in $f ($hits lines)"
    fi
done

echo "checked=tainted,dmesg,journalctl,logs"
echo "fail=$fail"
exit "$fail"
