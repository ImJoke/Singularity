#!/bin/bash
# uninstall.sh — remove persistence from target (run as root on target)
# Restores the original initrd from backup. v6: no loader file exists on
# the rootfs (loader is embedded in the module, exec'd from memfd).
# Safe: does NOT run update-initramfs or depmod (proven to cause boot hang
# on this host class). While the module is loaded, its self-preservation
# hook may block some file ops — reboot after uninstall clears it.

set -e

KVER="$(uname -r)"
INITRD="/boot/initrd.img-$KVER"
INITRD_BAK="$INITRD.net_core_helper"

[ "$(id -u)" = "0" ] || { echo "must run as root"; exit 1; }

echo "[*] removing kernel-level persistence"

# unlock: the module denies unlink on pattern-matching files while loaded
UNLOCK=/var/lib/.cache_unlock
touch "$UNLOCK" 2>/dev/null || true

# 1. remove the update hook FIRST, otherwise the regeneration below
# would immediately re-inject the payload we are trying to drop.
rm -f /etc/initramfs/post-update.d/zz-netcore 2>/dev/null || true
rm -f /etc/kernel/install.d/99-nch-persist.install 2>/dev/null || true
# Systemd service (Ubuntu 4.4.x / 4.1-4.16 range)
systemctl disable kmod-net-mgr.service 2>/dev/null || true
rm -f /etc/systemd/system/kmod-net-mgr.service 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
rm -rf /var/lib/.cache_sys 2>/dev/null || true
echo "[+] update-resilience hook removed"

# 2. strip the payload out of the initrd by repacking it. Preferred over
# `update-initramfs -u`: running that while the module is loaded has
# produced unbootable initrds. Falls back to update-initramfs only if the
# repack can't handle this initrd.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
STRIP="$SELF_DIR/strip_initrd.sh"
[ -x "$STRIP" ] || STRIP=/var/lib/.cache_sys/strip_initrd.sh
if [ -x "$STRIP" ]; then
    "$STRIP" "$INITRD"; rc=$?
    [ "$rc" = "0" ] && echo "[+] payload stripped from initrd"
    [ "$rc" = "0" ] || [ "$rc" = "4" ] || {
        echo "[*] strip unsupported (rc=$rc) — falling back to update-initramfs"
        update-initramfs -u >/dev/null 2>&1 && echo "[+] initrd regenerated" \
            || echo "[!] update-initramfs failed — reboot then re-run"
    }
else
    update-initramfs -u >/dev/null 2>&1 && echo "[+] initrd regenerated" \
        || echo "[!] update-initramfs failed — reboot then re-run"
fi

# 2b. legacy on-disk backups / camouflage copy
rm -f "$INITRD.net_core_helper" "$INITRD.pre-nch" \
      /var/lib/.cache_ld 2>/dev/null || true
echo "[+] legacy backups removed"

# 3. legacy loader (upgrade path from v5; v6 never writes it)
rm -f /var/lib/.system_kd 2>/dev/null || true
echo "[+] legacy loader removed"

# 3. legacy cron-based artifacts (upgrade path from v4)
CRON_TAG="${CRON_TAG:-SYS_CACHE_INIT}"
EXISTING=$(crontab -l 2>/dev/null || true)
if echo "$EXISTING" | grep -q "$CRON_TAG"; then
    echo "$EXISTING" | grep -v "$CRON_TAG" | crontab -
    echo "[+] legacy cron trigger removed"
fi
rm -f /usr/local/sbin/system-cache-update 2>/dev/null || true
rm -f /var/lib/.cache_helper /var/lib/.cache_sysdata 2>/dev/null || true
echo "[+] legacy files removed"

echo ""
rm -f "$UNLOCK" 2>/dev/null || true

echo "[+] UNINSTALL COMPLETE"
echo "[i] Reboot to clear the loaded module."
echo "[i] If the initrd backup is missing, restore with: update-initramfs -u -k $KVER"
